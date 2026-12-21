//! Bounded, deterministic room state. Only private control operations publish answers.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

pub const DEFAULT_DESCRIPTION: &str = "Ask the owner's Claude a question about this topic. Everyone with this link can read and join the conversation.";
pub const MAX_QUESTION: usize = 16 * 1024;
pub const MAX_ANSWER: usize = 64 * 1024;
pub const MAX_DESCRIPTION: usize = 4 * 1024;
pub const MAX_TRANSCRIPT: usize = 8 * 1024 * 1024;
pub const MAX_LIFETIME: u64 = 7 * 86400;
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Question {
    pub id: String,
    pub text: String,
    #[serde(default)]
    pub display_name: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub request_id: String,
    pub lease: String,
    pub generation: u64,
    pub text: String,
}
#[derive(Clone, Serialize)]
pub struct Message {
    pub id: String,
    pub role: &'static str,
    pub text: String,
    pub timestamp: u64,
    pub request_id: String,
    pub state: &'static str,
    pub display_name: String,
}
#[derive(Clone, Debug, Serialize)]
pub struct Event {
    pub id: u64,
    pub kind: &'static str,
    pub data: Value,
}
struct Entry {
    question: Question,
    index: usize,
    lease: Option<(String, u64, Instant)>,
    reply: Option<String>,
}
pub type Result<T> = std::result::Result<T, (u16, &'static str)>;
pub struct RoomState {
    title: String,
    description: String,
    expires: u64,
    end: Instant,
    ceiling: Instant,
    pub state: &'static str,
    entries: HashMap<String, Entry>,
    queue: VecDeque<String>,
    messages: Vec<Message>,
    events: VecDeque<Event>,
    event_bytes: usize,
    transcript_bytes: usize,
    cursor: u64,
    generation: u64,
    pub waiter: Option<u64>,
    active: Option<String>,
    last_controller: Instant,
    paused: bool,
    tokens: f64,
    refill: Instant,
    watch: bool,
    suggest: bool,
    history: super::history::History,
}
pub fn valid_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
pub fn metadata(title: &str, description: &str, expires_in: u64) -> Result<String> {
    if title.trim().is_empty() || title.len() > 256 || title.chars().any(char::is_control) {
        return Err((
            400,
            "title must be 1–256 UTF-8 bytes without control characters",
        ));
    }
    if description.len() > MAX_DESCRIPTION {
        return Err((413, "description exceeds 4 KiB"));
    }
    if expires_in == 0 || expires_in > MAX_LIFETIME {
        return Err((400, "expiry must be between 1s and 7d"));
    }
    Ok(if description.trim().is_empty() {
        DEFAULT_DESCRIPTION.into()
    } else {
        description.into()
    })
}
impl RoomState {
    pub fn new(title: String, description: String, expires_in: u64, now: u64) -> Result<Self> {
        let description = metadata(&title, &description, expires_in)?;
        let clock = Instant::now();
        Ok(Self {
            title,
            description,
            expires: now + expires_in,
            end: clock + Duration::from_secs(expires_in),
            ceiling: clock + Duration::from_secs(MAX_LIFETIME),
            state: "starting",
            entries: HashMap::new(),
            queue: VecDeque::new(),
            messages: Vec::new(),
            events: VecDeque::new(),
            event_bytes: 0,
            transcript_bytes: 0,
            cursor: 0,
            generation: 0,
            waiter: None,
            active: None,
            last_controller: clock,
            paused: false,
            tokens: 4.0,
            refill: clock,
            watch: false,
            suggest: false,
            history: Default::default(),
        })
    }
    pub fn configure(&mut self, watch: bool, history: bool, suggest: bool) {
        self.watch = watch;
        self.suggest = suggest;
        self.history.enabled = history || watch || suggest;
        self.history.suggest = suggest;
        if watch || suggest {
            self.state = "ready";
        }
    }
    fn open(&mut self) -> Result<()> {
        self.tick();
        if self.state == "closed" {
            return Err((410, "room closed"));
        }
        Ok(())
    }
    pub fn history_attach(&mut self, p: &str) -> Result<Value> {
        self.open()?;
        self.history.attach(p)?;
        Ok(self.history.metadata())
    }
    pub fn history_begin(&mut self, p: &str, id: String, size: usize, base: u64) -> Result<Value> {
        self.open()?;
        self.history.begin(p, id, size, base)?;
        Ok(json!({"accepted":true}))
    }
    pub fn history_chunk(&mut self, p: &str, id: &str, offset: usize, data: &str) -> Result<Value> {
        self.open()?;
        self.history.chunk(p, id, offset, data)?;
        Ok(json!({"accepted":true}))
    }
    pub fn history_commit(&mut self, p: &str, id: &str) -> Result<Value> {
        self.open()?;
        if self.history.commit(p, id, crate::ohttp::now())? {
            self.event("session.updated", self.history.metadata());
        }
        Ok(self.history.metadata())
    }
    pub fn history_heartbeat(&mut self, p: &str, following: bool, error: bool) -> Result<Value> {
        self.open()?;
        if self.history.heartbeat(p, following, error)? {
            self.event("session.source", self.history.metadata());
        }
        Ok(self.history.metadata())
    }
    fn chat_fits(&self, added: usize) -> bool {
        if !self.history.enabled {
            return true;
        }
        let reserved = if self.suggest {
            0
        } else {
            self.entries.values().filter(|e| e.reply.is_none()).count() * (MAX_ANSWER * 6 + 2048)
        };
        serde_json::to_vec(&self.messages).unwrap().len() + reserved + added <= 2 * 1024 * 1024
    }
    fn event(&mut self, kind: &'static str, data: Value) {
        self.cursor += 1;
        let e = Event {
            id: self.cursor,
            kind,
            data,
        };
        self.event_bytes += serde_json::to_vec(&e).unwrap().len();
        self.events.push_back(e);
        while self.events.len() > 512 || self.event_bytes > 4 * 1024 * 1024 {
            self.event_bytes -= serde_json::to_vec(&self.events.pop_front().unwrap())
                .unwrap()
                .len();
        }
    }
    fn transition(&mut self, state: &'static str) {
        if self.state != state {
            self.state = state;
            self.event("room.state", json!({"state":state}));
        }
    }
    pub fn tick(&mut self) {
        self.tick_at(Instant::now());
    }
    fn tick_at(&mut self, clock: Instant) {
        if self.state == "closed" {
            return;
        }
        if self.history.tick(clock) {
            self.event("session.source", self.history.metadata());
            if self.suggest {
                self.close("the owner's herd stopped publishing");
                return;
            }
        }
        if self.suggest {
            if self.history.attached() {
                self.last_controller = clock;
            } else if clock.duration_since(self.last_controller) >= Duration::from_secs(60) {
                self.close("the owner's herd stopped publishing");
                return;
            }
        }
        if clock >= self.end {
            self.close("expired");
            return;
        }
        if let Some(id) = self.active.clone() {
            if self.entries[&id]
                .lease
                .as_ref()
                .is_some_and(|(_, _, deadline)| clock >= *deadline)
            {
                let entry = self.entries.get_mut(&id).unwrap();
                self.messages[entry.index].state = "interrupted";
                entry.lease = None;
                self.active = None;
                self.paused = true;
                self.event("answer.failed", json!({"request_id":id,"state":"interrupted","error":"answer deadline exceeded"}));
                self.transition("unavailable");
            }
        } else if !self.watch
            && !self.suggest
            && self.waiter.is_none()
            && self.state != "starting"
            && clock.duration_since(self.last_controller) >= Duration::from_secs(90)
        {
            self.transition("unavailable");
        }
    }
    pub fn session(&mut self) -> Value {
        self.tick();
        json!({"version":if self.history.enabled {2} else {1},"mode":if self.watch {"watch"} else if self.suggest {"suggest"} else {"talk"},"history":if self.history.enabled {self.history.metadata()} else {Value::Null},"title":self.title,"description":self.description,"state":self.state,"expires":self.expires,
            "limits":{"question_bytes":MAX_QUESTION,"answer_bytes":MAX_ANSWER,"description_bytes":MAX_DESCRIPTION,
            "queued":8,"questions":100,"event_streams":4}})
    }
    pub fn snapshot(&mut self) -> Value {
        self.tick();
        json!({"messages":self.messages,"cursor":self.cursor,"state":self.state,"history":if self.history.enabled {self.history.snapshot()} else {Value::Null}})
    }
    pub fn receipt(&self, id: &str) -> Result<Value> {
        let entry = self.entries.get(id).ok_or((404, "message not found"))?;
        Ok(json!({"id":id,"state":self.messages[entry.index].state,
            "queue_position":self.queue.iter().position(|s| s == id).map(|p| p + 1),
            "answer":entry.reply}))
    }
    pub fn submit(&mut self, q: Question, now: u64) -> Result<Value> {
        self.tick();
        if self.watch {
            return Err((403, "this session is watch only"));
        }
        if !valid_id(&q.id)
            || q.text.trim().is_empty()
            || q.display_name.len() > 80
            || q.display_name.chars().any(char::is_control)
        {
            return Err((400, "invalid message ID, text or display name"));
        }
        if q.text.len() > MAX_QUESTION {
            return Err((413, "question exceeds 16 KiB"));
        }
        if let Some(entry) = self.entries.get(&q.id) {
            if entry.question != q {
                return Err((409, "message ID already used with different content"));
            }
            return self.receipt(&q.id);
        }
        if self.state == "closed" {
            return Err((410, "room closed"));
        }
        if self.suggest
            && self
                .messages
                .iter()
                .filter(|m| m.state == "suggested")
                .count()
                >= 20
        {
            return Err((429, "too many pending suggestions"));
        }
        if !["ready", "answering"].contains(&self.state) {
            return Err((503, "the owner needs to resume Claude"));
        }
        if !self.chat_fits(q.text.len() * 6 + MAX_ANSWER * 6 + 4096) {
            return Err((429, "room view capacity reached"));
        }
        if self.queue.len() >= 8
            || self.entries.len() >= 100
            || self.transcript_bytes + q.text.len() + MAX_ANSWER + 2048 > MAX_TRANSCRIPT
        {
            return Err((429, "room capacity reached"));
        }
        let clock = Instant::now();
        self.tokens =
            (self.tokens + clock.duration_since(self.refill).as_secs_f64() / 6.0).min(4.0);
        self.refill = clock;
        if self.tokens < 1.0 {
            return Err((429, "too many new questions; try again later"));
        }
        self.tokens -= 1.0;
        let message = Message {
            id: q.id.clone(),
            role: "user",
            text: q.text.clone(),
            timestamp: now,
            request_id: q.id.clone(),
            state: if self.suggest { "suggested" } else { "queued" },
            display_name: q.display_name.clone(),
        };
        self.transcript_bytes += q.text.len() + q.display_name.len() + 512;
        if !self.suggest {
            self.queue.push_back(q.id.clone());
        }
        self.entries.insert(
            q.id.clone(),
            Entry {
                question: q.clone(),
                index: self.messages.len(),
                lease: None,
                reply: None,
            },
        );
        self.messages.push(message.clone());
        self.event("message.accepted", json!(message));
        self.receipt(&q.id)
    }
    pub fn attach(&mut self, caller: u64) -> Result<()> {
        self.tick();
        if self.state == "closed" {
            return Err((410, "room closed"));
        }
        if self.watch || self.suggest {
            return Err((409, "watch-only sessions do not have a question controller"));
        }
        if self.paused {
            return Err((409, "interrupted answer; start a new room"));
        }
        if self.waiter.is_some() || self.active.is_some() {
            return Err((409, "controller already attached or answering"));
        }
        self.waiter = Some(caller);
        self.last_controller = Instant::now();
        self.transition("ready");
        Ok(())
    }
    pub fn detach(&mut self, caller: u64) {
        if self.waiter == Some(caller) {
            self.waiter = None;
            self.last_controller = Instant::now();
        }
    }
    pub fn claim(&mut self, caller: u64) -> Result<Option<Value>> {
        self.tick();
        if self.state == "closed" {
            return Err((410, "room closed"));
        }
        if self.waiter != Some(caller) {
            return Err((409, "controller detached"));
        }
        let Some(id) = self.queue.pop_front() else {
            return Ok(None);
        };
        self.generation += 1;
        let lease = aih_ohttp::hex(&aih_ohttp::rand_bytes::<32>());
        let entry = self.entries.get_mut(&id).unwrap();
        entry.lease = Some((
            lease.clone(),
            self.generation,
            Instant::now() + Duration::from_secs(600),
        ));
        self.messages[entry.index].state = "answering";
        let question = entry.question.clone();
        self.active = Some(id.clone());
        self.waiter = None;
        self.transition("answering");
        self.event(
            "answer.started",
            json!({"request_id":id,"state":"answering"}),
        );
        Ok(Some(
            json!({"question":question,"lease":lease,"generation":self.generation,"answer_deadline_seconds":600}),
        ))
    }
    pub fn reply(&mut self, r: Reply, now: u64) -> Result<Value> {
        self.tick();
        if self.state == "closed" {
            return Err((410, "room closed"));
        }
        if r.text.len() > MAX_ANSWER {
            return Err((413, "answer exceeds 64 KiB"));
        }
        if r.text.trim().is_empty() {
            return Err((400, "empty answer"));
        }
        let entry = self
            .entries
            .get_mut(&r.request_id)
            .ok_or((404, "question not found"))?;
        if !entry
            .lease
            .as_ref()
            .is_some_and(|(lease, generation, _)| *lease == r.lease && *generation == r.generation)
        {
            return Err((409, "stale or invalid delivery lease"));
        }
        if let Some(body) = &entry.reply {
            return if body == &r.text {
                self.receipt(&r.request_id)
            } else {
                Err((409, "reply already published with different content"))
            };
        }
        self.transcript_bytes += r.text.len() + 512;
        entry.reply = Some(r.text.clone());
        self.messages[entry.index].state = "completed";
        let m = Message {
            id: format!("{}-answer", r.request_id),
            role: "assistant",
            text: r.text,
            timestamp: now,
            request_id: r.request_id.clone(),
            state: "completed",
            display_name: String::new(),
        };
        self.messages.push(m.clone());
        self.active = None;
        self.last_controller = Instant::now();
        self.event("answer.completed", json!(m));
        self.transition("ready");
        self.receipt(&r.request_id)
    }
    pub fn say(&mut self, text: String, now: u64) -> Result<Value> {
        self.tick();
        if self.state == "closed" {
            return Err((410, "room closed"));
        }
        if text.trim().is_empty() {
            return Err((400, "empty message"));
        }
        if text.len() > MAX_ANSWER {
            return Err((413, "message exceeds 64 KiB"));
        }
        if !self.chat_fits(text.len() * 6 + 2048)
            || self.transcript_bytes + text.len() + 512 > MAX_TRANSCRIPT
        {
            return Err((429, "room capacity reached"));
        }
        self.transcript_bytes += text.len() + 512;
        let id = aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>());
        let m = Message {
            id: id.clone(),
            role: "owner",
            text,
            timestamp: now,
            request_id: id,
            state: "completed",
            display_name: "Owner".into(),
        };
        self.messages.push(m.clone());
        self.event("message.accepted", json!(m));
        Ok(json!(m))
    }
    pub fn suggestions(&self) -> Value {
        json!(self
            .messages
            .iter()
            .filter(|m| m.state == "suggested")
            .collect::<Vec<_>>())
    }
    pub fn resolve(&mut self, id: &str, state: &str) -> Result<Value> {
        self.tick();
        let state = match state {
            "sent" => "sent",
            "dismissed" => "dismissed",
            _ => return Err((400, "state must be sent or dismissed")),
        };
        let index = self
            .entries
            .get(id)
            .ok_or((404, "suggestion not found"))?
            .index;
        if self.messages[index].state == "suggested" {
            self.messages[index].state = state;
            self.event(
                "suggestion.resolved",
                json!({"request_id":id,"state":state}),
            );
        }
        self.receipt(id)
    }
    pub fn extend(&mut self, seconds: u64) -> Result<Value> {
        self.tick();
        if self.state == "closed" {
            return Err((410, "room closed"));
        }
        let end = self.end + Duration::from_secs(seconds);
        if end > self.ceiling {
            return Err((400, "room lifetime cannot exceed 7d"));
        }
        self.end = end;
        self.expires += seconds;
        self.event("room.extended", json!({"expires":self.expires}));
        Ok(json!({"expires":self.expires}))
    }
    pub fn replay(&mut self, after: u64) -> Result<Vec<Event>> {
        self.tick();
        if after > self.cursor || self.events.front().is_some_and(|e| after < e.id - 1) {
            return Err((409, "reset_required"));
        }
        Ok(self
            .events
            .iter()
            .filter(|e| e.id > after)
            .cloned()
            .collect())
    }
    pub fn close(&mut self, reason: &str) {
        if self.state == "closed" {
            return;
        }
        for entry in self.entries.values_mut() {
            let m = &mut self.messages[entry.index];
            if m.state == "queued" || m.state == "answering" || m.state == "suggested" {
                m.state = "interrupted";
            }
            entry.lease = None;
        }
        self.queue.clear();
        self.active = None;
        self.waiter = None;
        self.transition("closed");
        self.event("room.closed", json!({"reason":reason,"state":"closed"}));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn room() -> RoomState {
        RoomState::new("Storage".into(), " ".into(), 3600, 10).unwrap()
    }
    fn question(n: u64) -> Question {
        Question {
            id: format!("{n:032x}"),
            text: "Why SQLite?".into(),
            display_name: "Sam".into(),
        }
    }
    fn suggest_room() -> RoomState {
        let mut s = room();
        s.configure(false, true, true);
        s
    }
    #[test]
    fn suggest_mode_needs_no_controller_and_stores_suggestions() {
        let mut s = suggest_room();
        assert_eq!(s.session()["mode"], "suggest");
        assert_eq!(s.state, "ready");
        s.tick_at(Instant::now() + Duration::from_secs(30));
        assert_eq!(s.state, "ready");
        assert_eq!(s.attach(1).unwrap_err().0, 409);
        s.submit(question(1), 11).unwrap();
        assert_eq!(s.suggestions()[0]["state"], "suggested");
        assert_eq!(
            s.receipt(&question(1).id).unwrap()["queue_position"],
            Value::Null
        );
    }
    #[test]
    fn suggestions_resolve_once_and_cap_at_twenty_pending() {
        let mut s = suggest_room();
        s.submit(question(1), 11).unwrap();
        assert_eq!(s.resolve(&question(1).id, "bogus").unwrap_err().0, 400);
        assert_eq!(s.resolve(&question(9).id, "sent").unwrap_err().0, 404);
        s.resolve(&question(1).id, "sent").unwrap();
        let cursor = s.cursor;
        s.resolve(&question(1).id, "dismissed").unwrap();
        assert_eq!(s.cursor, cursor);
        assert_eq!(s.snapshot()["messages"][0]["state"], "sent");
        assert_eq!(s.suggestions(), json!([]));
        for n in 2..22 {
            s.tokens = 4.0;
            s.submit(question(n), 12).unwrap();
        }
        s.tokens = 4.0;
        assert_eq!(s.submit(question(22), 12).unwrap_err().0, 429);
    }
    #[test]
    fn closing_interrupts_pending_suggestions_only() {
        let mut s = suggest_room();
        s.submit(question(1), 11).unwrap();
        s.tokens = 4.0;
        s.submit(question(2), 12).unwrap();
        s.resolve(&question(1).id, "sent").unwrap();
        s.close("x");
        let snapshot = s.snapshot();
        assert_eq!(snapshot["messages"][0]["state"], "sent");
        assert_eq!(snapshot["messages"][1]["state"], "interrupted");
        assert_eq!(s.suggestions(), json!([]));
    }
    #[test]
    fn a_suggest_room_closes_when_its_publisher_lapses() {
        let mut s = suggest_room();
        s.history_attach(&"a".repeat(32)).unwrap();
        s.tick_at(Instant::now() + Duration::from_secs(44));
        assert_eq!(s.state, "ready");
        s.tick_at(Instant::now() + Duration::from_secs(46));
        assert_eq!(s.state, "closed");
        assert_eq!(s.submit(question(1), 11).unwrap_err().0, 410);
        let mut watch = room();
        watch.configure(true, true, false);
        watch.history_attach(&"a".repeat(32)).unwrap();
        watch.tick_at(Instant::now() + Duration::from_secs(46));
        assert_eq!(watch.state, "ready");
    }
    #[test]
    fn a_suggest_room_without_a_publisher_closes_after_a_minute() {
        let mut s = suggest_room();
        s.tick_at(Instant::now() + Duration::from_secs(59));
        assert_eq!(s.state, "ready");
        s.tick_at(Instant::now() + Duration::from_secs(61));
        assert_eq!(s.state, "closed");
        let mut attached = suggest_room();
        attached.history_attach(&"a".repeat(32)).unwrap();
        attached.tick_at(Instant::now() + Duration::from_secs(30));
        assert_eq!(attached.state, "ready");
        let mut watch = room();
        watch.configure(true, true, false);
        watch.tick_at(Instant::now() + Duration::from_secs(61));
        assert_eq!(watch.state, "ready");
    }
    #[test]
    fn an_attached_suggest_room_refreshes_its_no_publisher_clock() {
        let mut s = suggest_room();
        s.history_attach(&"a".repeat(32)).unwrap();
        let t = Instant::now();
        s.tick_at(t + Duration::from_secs(40));
        assert_eq!(s.state, "ready");
        assert_eq!(s.last_controller, t + Duration::from_secs(40));
        s.history_heartbeat(&"a".repeat(32), false, false).unwrap();
        s.tick_at(Instant::now() + Duration::from_secs(59));
        assert_eq!(s.state, "ready");
        s.tick_at(Instant::now() + Duration::from_secs(61));
        assert_eq!(s.state, "closed");
    }
    #[test]
    fn metadata_and_exactly_once_delivery() {
        let mut s = room();
        assert_eq!(s.session()["description"], DEFAULT_DESCRIPTION);
        assert_eq!(s.snapshot()["messages"], json!([]));
        assert_eq!(s.submit(question(1), 11).unwrap_err().0, 503);
        s.attach(1).unwrap();
        s.submit(question(1), 11).unwrap();
        assert_eq!(s.submit(question(1), 12).unwrap()["queue_position"], 1);
        let mut changed = question(1);
        changed.text = "other".into();
        assert_eq!(s.submit(changed, 12).unwrap_err().0, 409);
        let claim = s.claim(1).unwrap().unwrap();
        assert!(s.attach(2).is_err());
        let reply = Reply {
            request_id: question(1).id,
            lease: claim["lease"].as_str().unwrap().into(),
            generation: 1,
            text: "Our earlier decision.".into(),
        };
        s.reply(reply.clone(), 13).unwrap();
        let cursor = s.cursor;
        s.reply(reply.clone(), 14).unwrap();
        assert_eq!(s.cursor, cursor);
        let mut stale = reply;
        stale.generation = 0;
        assert!(s.reply(stale, 14).is_err());
        assert_eq!(s.messages.len(), 2);
    }
    #[test]
    fn an_idle_wait_is_available_beyond_ninety_seconds() {
        let mut s = room();
        s.attach(7).unwrap();
        s.tick_at(Instant::now() + Duration::from_secs(120));
        assert_eq!(s.state, "ready");
        s.submit(question(1), 11).unwrap();
        assert!(s.claim(7).unwrap().is_some());
        s.tick_at(Instant::now() + Duration::from_secs(601));
        assert_eq!(s.state, "unavailable");
        assert!(s.attach(8).is_err());
        assert_eq!(s.messages[0].state, "interrupted");
    }
    #[test]
    fn bounded_metadata_and_event_reset() {
        assert!(metadata("title", &"x".repeat(4097), 3600).is_err());
        let mut s = room();
        for _ in 0..600 {
            s.event("room.state", json!({}));
        }
        assert_eq!(s.events.len(), 512);
        assert_eq!(s.replay(0).unwrap_err().0, 409);
        assert_eq!(s.replay(600).unwrap().len(), 0);
    }
    #[test]
    fn bounded_queue_is_fifo_and_deduplication_survives_event_trimming() {
        let mut s = room();
        s.attach(1).unwrap();
        for i in 1..=8 {
            s.tokens = 4.0;
            s.submit(question(i), 11).unwrap();
        }
        s.tokens = 4.0;
        assert_eq!(s.submit(question(9), 11).unwrap_err().0, 429);
        for _ in 0..600 {
            s.event("room.state", json!({}));
        }
        assert_eq!(s.submit(question(1), 12).unwrap()["queue_position"], 1);
        assert_eq!(s.queue.len(), 8);
        let claim = s.claim(1).unwrap().unwrap();
        assert_eq!(claim["question"]["id"], question(1).id);
        let reply = Reply {
            request_id: question(1).id,
            lease: claim["lease"].as_str().unwrap().into(),
            generation: 1,
            text: "Answer".into(),
        };
        s.close("owner stopped");
        assert_eq!(s.reply(reply, 13).unwrap_err().0, 410);
        assert_eq!(s.messages[0].state, "interrupted");
    }
    #[test]
    fn owner_messages_and_extension() {
        let mut s = room();
        assert_eq!(s.say("Back in 5".into(), 11).unwrap()["role"], "owner");
        assert_eq!(s.extend(1800).unwrap()["expires"], 10 + 5400);
        s.tick_at(Instant::now() + Duration::from_secs(3700));
        assert_ne!(s.state, "closed");
        assert_eq!(s.extend(MAX_LIFETIME).unwrap_err().0, 400);
        s.close("owner stopped");
        assert_eq!(s.say("late".into(), 12).unwrap_err().0, 410);
        assert_eq!(s.extend(1).unwrap_err().0, 410);
    }
}

#[cfg(test)]
mod history_tests {
    use super::*;
    #[test]
    fn watch_rooms_never_accept_guest_writes_or_need_a_waiter() {
        let mut s = RoomState::new("Watch".into(), "Recap".into(), 3600, 10).unwrap();
        s.configure(true, true, false);
        assert_eq!(s.session()["version"], 2);
        assert!(s.attach(1).is_err());
        let q = Question {
            id: "1".repeat(32),
            text: "run a command".into(),
            display_name: String::new(),
        };
        assert_eq!(s.submit(q, 10).unwrap_err().0, 403);
        s.tick_at(Instant::now() + Duration::from_secs(95));
        assert_eq!(s.state, "ready");
        s.close("stopped");
        assert!(s.history_attach(&"a".repeat(32)).is_err());
    }
}
