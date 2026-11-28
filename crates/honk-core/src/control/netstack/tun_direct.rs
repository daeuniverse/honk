use super::*;

#[derive(Default)]
struct Entry {
    id: Option<FlowId>,
    queued: bool,
}

pub(super) struct Bindings {
    entries: Box<[Entry]>,
    ready: std::collections::VecDeque<FlowId>,
}

impl Bindings {
    pub(super) fn mark(&mut self, id: FlowId) -> bool {
        let Some(entry) = self
            .entries
            .get_mut(id.index())
            .filter(|e| e.id == Some(id))
        else {
            return false;
        };
        if !std::mem::replace(&mut entry.queued, true) {
            self.ready.push_back(id);
        }
        true
    }
}
