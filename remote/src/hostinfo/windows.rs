//! Windows host facts without subprocesses or WMI. These APIs and HKLM values
//! are readable by LocalService as well as interactive users. Keep individual
//! failures optional so one missing firmware value cannot hide the OS version.

use super::SystemJson;
use std::{mem::size_of, ptr};
use windows_sys::{
    Wdk::System::SystemServices::RtlGetVersion,
    Win32::{
        Foundation::ERROR_SUCCESS,
        System::{
            Registry::{
                RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
                RRF_SUBKEY_WOW6464KEY,
            },
            SystemInformation::{
                GlobalMemoryStatusEx, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64,
                IMAGE_FILE_MACHINE_ARMNT, IMAGE_FILE_MACHINE_I386, MEMORYSTATUSEX,
                OSVERSIONINFOEXW,
            },
            Threading::{
                GetActiveProcessorCount, GetCurrentProcess, IsWow64Process2, ALL_PROCESSOR_GROUPS,
            },
            WindowsProgramming::GetUserNameW,
        },
    },
};

const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

pub(super) fn system() -> SystemJson {
    let version = version();
    let product = registry_string(CURRENT_VERSION, "ProductName");
    let release = registry_string(CURRENT_VERSION, "DisplayVersion");
    let os = os_name(product, release, version.as_ref());
    let kernel = version.as_ref().map(|v| {
        let mut name = format!(
            "Windows NT {}.{}.{}",
            v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber
        );
        if let Some(revision) = registry_dword(CURRENT_VERSION, "UBR") {
            name.push_str(&format!(".{revision}"));
        }
        name
    });
    let brand = registry_string(
        r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        "ProcessorNameString",
    );
    let count = unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) };
    let cpu = match (count, brand) {
        (0, brand) => brand,
        (n, Some(brand)) => Some(format!("{n} × {brand}")),
        (n, None) => Some(format!("{n} cores")),
    };
    let bios = r"HARDWARE\DESCRIPTION\System\BIOS";
    let model = match (
        registry_string(bios, "SystemManufacturer"),
        registry_string(bios, "SystemProductName"),
    ) {
        (Some(maker), Some(model)) if !model.starts_with(&maker) => {
            Some(format!("{maker} {model}"))
        }
        (_, Some(model)) => Some(model),
        (maker, None) => maker,
    };
    let mut memory = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    let memory = (unsafe { GlobalMemoryStatusEx(&mut memory) } != 0).then(|| {
        format!(
            "{} GB",
            (memory.ullTotalPhys as f64 / (1u64 << 30) as f64).round() as u64
        )
    });
    SystemJson {
        user: account(),
        user_name: None,
        os,
        kernel,
        arch: architecture(),
        model,
        cpu,
        memory,
    }
}

fn architecture() -> Option<String> {
    let (mut process, mut native) = (0, 0);
    // GetNativeSystemInfo can still describe the emulated x64 CPU on ARM64.
    // IsWow64Process2 explicitly returns the host machine, regardless of ours.
    if unsafe { IsWow64Process2(GetCurrentProcess(), &mut process, &mut native) } == 0 {
        return None;
    }
    match native {
        IMAGE_FILE_MACHINE_AMD64 => Some("x86_64"),
        IMAGE_FILE_MACHINE_ARM64 => Some("aarch64"),
        IMAGE_FILE_MACHINE_I386 => Some("x86"),
        IMAGE_FILE_MACHINE_ARMNT => Some("arm"),
        _ => None,
    }
    .map(str::to_owned)
}

pub(super) fn account() -> Option<String> {
    // Unlike USERNAME, the token API identifies LocalService correctly and is
    // not fooled by a stale or overridden environment variable.
    let mut buf = [0u16; 257]; // UNLEN + terminator
    let mut len = buf.len() as u32;
    if unsafe { GetUserNameW(buf.as_mut_ptr(), &mut len) } == 0 {
        return None;
    }
    wide_string(&buf[..len as usize])
}

fn version() -> Option<OSVERSIONINFOEXW> {
    let mut version = OSVERSIONINFOEXW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOEXW>() as u32,
        ..Default::default()
    };
    // RtlGetVersion accepts either structure when its size is set. Unlike
    // GetVersionEx, its result is not capped by our application manifest.
    (unsafe { RtlGetVersion((&mut version as *mut OSVERSIONINFOEXW).cast()) } == 0)
        .then_some(version)
}

fn os_name(
    product: Option<String>,
    release: Option<String>,
    version: Option<&OSVERSIONINFOEXW>,
) -> Option<String> {
    let mut product = product?;
    // Windows 11 can retain "Windows 10" in ProductName. The same NT version
    // also covers Server, so never infer a desktop name from build alone.
    if version
        .is_some_and(|v| v.wProductType == 1 && v.dwMajorVersion == 10 && v.dwBuildNumber >= 22000)
        && product.starts_with("Windows 10")
    {
        product = product.replacen("Windows 10", "Windows 11", 1);
    }
    if let Some(release) = release {
        product.push(' ');
        product.push_str(&release);
    }
    Some(product)
}

fn wide_string(buf: &[u16]) -> Option<String> {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let text = String::from_utf16_lossy(&buf[..len]).trim().to_owned();
    (!text.is_empty()).then_some(text)
}

fn registry_string(key: &str, name: &str) -> Option<String> {
    let key: Vec<_> = key.encode_utf16().chain(Some(0)).collect();
    let name: Vec<_> = name.encode_utf16().chain(Some(0)).collect();
    let flags = RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY;
    let mut bytes = 0;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            flags,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut bytes,
        )
    };
    if status != ERROR_SUCCESS || bytes == 0 || bytes > 64 * 1024 {
        return None;
    }
    let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            flags,
            ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    (status == ERROR_SUCCESS)
        .then(|| wide_string(&buf[..bytes as usize / 2]))
        .flatten()
}

fn registry_dword(key: &str, name: &str) -> Option<u32> {
    let key: Vec<_> = key.encode_utf16().chain(Some(0)).collect();
    let name: Vec<_> = name.encode_utf16().chain(Some(0)).collect();
    let mut value = 0u32;
    let mut bytes = size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY,
            ptr::null_mut(),
            (&mut value as *mut u32).cast(),
            &mut bytes,
        )
    };
    (status == ERROR_SUCCESS && bytes == size_of::<u32>() as u32).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_windows_11_from_server_with_stale_product_name() {
        let version = OSVERSIONINFOEXW {
            dwMajorVersion: 10,
            dwBuildNumber: 26100,
            wProductType: 1,
            ..Default::default()
        };
        assert_eq!(
            os_name(
                Some("Windows 10 Pro".into()),
                Some("24H2".into()),
                Some(&version)
            )
            .as_deref(),
            Some("Windows 11 Pro 24H2")
        );
        let server = OSVERSIONINFOEXW {
            wProductType: 3,
            ..version
        };
        assert_eq!(
            os_name(
                Some("Windows Server 2025 Datacenter".into()),
                None,
                Some(&server)
            )
            .as_deref(),
            Some("Windows Server 2025 Datacenter")
        );
        let win10 = OSVERSIONINFOEXW {
            dwBuildNumber: 19045,
            ..version
        };
        assert_eq!(
            os_name(Some("Windows 10 Pro".into()), None, Some(&win10)).as_deref(),
            Some("Windows 10 Pro")
        );
        assert_eq!(os_name(None, None, Some(&version)), None);
    }

    #[test]
    fn reads_unicode_registry_values_and_handles_missing_values() {
        assert_eq!(wide_string(&[32, 0x05d0, 32, 0, 65]).as_deref(), Some("א"));
        assert_eq!(wide_string(&[0]), None);
        assert!(registry_string(CURRENT_VERSION, "ProductName").is_some());
        assert_eq!(
            registry_string(CURRENT_VERSION, "AIHerdMissingMetadataValue"),
            None
        );
        assert_eq!(registry_dword(CURRENT_VERSION, "ProductName"), None);
    }
}
