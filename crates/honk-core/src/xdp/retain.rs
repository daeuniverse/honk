use super::*;

pub(super) type Retained = OutputOwner;

const _: () = assert!(size_of::<Retained>() <= 128);

pub(super) fn fail_local_applications(realms: &mut [Realm], isolate: bool) {
    for realm in realms {
        failure_step(isolate, "fail local applications", || {
            realm.driver.fail_local_applications()
        });
    }
}

pub(super) fn retain_on_failure<T>(owner: T, report: impl FnOnce(), notify: impl FnOnce(&mut T)) {
    let mut owner = std::mem::ManuallyDrop::new(owner);
    failure_step(true, "report worker failure", report);
    failure_step(true, "notify retained applications", || notify(&mut owner));
}

pub(super) fn failure_step(isolate: bool, step: &'static str, notify: impl FnOnce()) {
    if !isolate {
        return notify();
    }
    if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(notify)) {
        // Even the destructor of an application-supplied panic payload can unwind.
        std::mem::forget(payload);
        tracing::error!(
            step,
            "XDP failure notification panicked; retaining original owners"
        );
    }
}

pub(super) fn release_completed_on(realms: &mut [Realm], completed: &mut [Option<&mut Retained>]) {
    if realms.iter().all(|realm| !realm.driver.is_local())
        && completed
            .iter()
            .flatten()
            .all(|output| output.local_peer.is_none())
    {
        return OutputOwner::release_batch(completed);
    }
    if let [realm] = realms {
        return release_with(completed, realm.driver.local_completer());
    }
    let mut last = None;
    release_with(completed, |output| {
        let scope = output.scope();
        let index = match last {
            Some((key, index)) if key == scope => index,
            _ => {
                let index = realms
                    .iter()
                    .position(|r| r.driver.is_local() && r.driver.scope() == scope);
                last = Some((scope, index));
                index
            }
        };
        index.is_some_and(|i| realms[i].driver.complete_local(output))
    });
}

fn release_with(
    completed: &mut [Option<&mut Retained>],
    mut local: impl FnMut(&mut Retained) -> bool,
) {
    let mut nonlocal = false;
    let mut pins = worker::BatchUnpin::default();
    for entry in &mut *completed {
        let Some(output) = entry.as_deref_mut() else {
            continue;
        };
        pins.push(output.local_peer.take());
        if local(output) {
            entry.take();
        } else {
            nonlocal = true;
        }
    }
    drop(local);
    if nonlocal {
        OutputOwner::release_batch(completed);
    }
}

#[cfg(test)]
pub(super) fn release_completed(completed: &mut [Option<&mut Retained>]) {
    release_completed_on(&mut [], completed);
}

impl ReturnPath {
    pub(crate) fn same_identity(self, other: Self) -> bool {
        self.realm == other.realm
            && self.mac == other.mac
            && self.vlan_proto == other.vlan_proto
            && self.vlan_count == other.vlan_count
            && self
                .vlan_tci
                .iter()
                .zip(other.vlan_tci)
                .all(|(old, new)| old & 0x0fff == new & 0x0fff)
    }
}

pub(super) fn return_header(
    path: ReturnPath,
    source: [u8; 6],
    physical_ifindex: u32,
    ipv6: bool,
) -> io::Result<honk_datapath::l2::EthernetHeader> {
    LinkPath {
        physical_ifindex,
        vlan_tci: path.vlan_tci,
        vlan_proto: path.vlan_proto,
        vlan_count: path.vlan_count,
    }
    .header(source, path.mac, ipv6)
    .ok_or_else(|| io::Error::other("invalid Ethernet return path"))
}
