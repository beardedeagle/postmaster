//! The watchdog's single ownership record and generation transitions.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::platform::{Identity, StorageId};

type Nonce = [u8; 16];

const MAGIC: [u8; 8] = *b"PMWSTATE";
const VERSION: [u8; 8] = 1_u64.to_le_bytes();
const BODY: usize = 184;
pub(super) const RECORD_LEN: usize = BODY + 32;

/// Admission token reused unchanged for every retry of one launch.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Admission {
    pub epoch: Nonce,
    pub attempt: Nonce,
    pub revision: u64,
}

/// Determines whether a generation can publish, run, or be cleaned up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(super) enum Phase {
    Idle,
    Preparing,
    Armed,
    ReapDead,
    ReapAborted,
}

/// Identities that bind one admitted launch to its storage and monitor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Launch {
    pub admission: Admission,
    pub generation: u64,
    pub owner: Identity,
    pub invocation: Nonce,
    pub monitor: Option<Identity>,
    pub storage: StorageId,
}

/// Persisted enrollment state, including the last launch for replay detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Record {
    pub epoch: Nonce,
    pub binding: [u8; 32],
    pub revision: u64,
    pub phase: Phase,
    pub launch: Option<Launch>,
}

/// Why an ownership transition was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    Stale,
    Busy,
    Conflict,
    Closed,
    Exhausted,
}

impl Refusal {
    /// Return a fixed diagnostic for the rejected transition.
    pub fn message(self) -> &'static str {
        match self {
            Self::Stale => "stale watchdog request",
            Self::Busy => "another launch owns the secrets directory",
            Self::Conflict => "watchdog request conflicts with the enrolled launch",
            Self::Closed => "watchdog launch is closing or closed",
            Self::Exhausted => "watchdog revision exhausted",
        }
    }
}

impl Record {
    /// Start an idle enrollment bound to the trusted plan and this boot.
    pub fn new(epoch: Nonce, binding: [u8; 32]) -> Self {
        Self {
            epoch,
            binding,
            revision: 0,
            phase: Phase::Idle,
            launch: None,
        }
    }

    /// Return the launch that still owns the directory, including during cleanup.
    pub fn active(self) -> Option<Launch> {
        if self.phase == Phase::Idle {
            return None;
        }
        self.launch
    }

    fn advance(self, phase: Phase) -> Result<Self, Refusal> {
        Ok(Self {
            revision: self.revision.checked_add(1).ok_or(Refusal::Exhausted)?,
            phase,
            ..self
        })
    }

    fn match_launch(
        self,
        admission: Admission,
        owner: Identity,
        invocation: Nonce,
        storage: StorageId,
    ) -> Result<Option<Launch>, Refusal> {
        if admission.epoch != self.epoch {
            return Err(Refusal::Stale);
        }
        let Some(launch) = self.launch.filter(|launch| launch.admission == admission) else {
            return Ok(None);
        };
        if launch.owner != owner || launch.invocation != invocation || launch.storage != storage {
            return Err(Refusal::Conflict);
        }
        Ok(Some(launch))
    }

    /// Admit a new generation or recognize a retry of the active attempt.
    ///
    /// # Errors
    /// Refuses stale or conflicting attempts, an occupied directory, or an
    /// exhausted record revision.
    pub fn begin(
        self,
        admission: Admission,
        owner: Identity,
        invocation: Nonce,
        storage: StorageId,
    ) -> Result<Self, Refusal> {
        if self
            .match_launch(admission, owner, invocation, storage)?
            .is_some()
        {
            return match self.phase {
                Phase::Preparing | Phase::Armed => Ok(self),
                Phase::Idle | Phase::ReapDead | Phase::ReapAborted => Err(Refusal::Closed),
            };
        }
        if self.phase != Phase::Idle {
            return Err(Refusal::Busy);
        }
        if admission.revision != self.revision {
            return Err(Refusal::Stale);
        }
        let mut record = self.advance(Phase::Preparing)?;
        record.launch = Some(Launch {
            admission,
            generation: record.revision,
            owner,
            invocation,
            monitor: None,
            storage,
        });
        Ok(record)
    }

    /// Arm the admitted launch once its monitor identity has been verified.
    ///
    /// # Errors
    /// Refuses closed or conflicting launches and transitions when the record
    /// cannot advance.
    pub fn ready(
        self,
        admission: Admission,
        generation: u64,
        owner: Identity,
        invocation: Nonce,
        monitor: Identity,
        storage: StorageId,
    ) -> Result<Self, Refusal> {
        let mut launch = self.require_launch(admission, generation, owner, invocation, storage)?;
        match self.phase {
            Phase::Preparing => {
                let mut record = self.advance(Phase::Armed)?;
                launch.monitor = Some(monitor);
                record.launch = Some(launch);
                Ok(record)
            }
            Phase::Armed if launch.monitor == Some(monitor) => Ok(self),
            Phase::Armed => Err(Refusal::Conflict),
            Phase::Idle | Phase::ReapDead | Phase::ReapAborted => Err(Refusal::Closed),
        }
    }

    /// Allow cleanup after the admitted launcher has decided it will never exec.
    ///
    /// # Errors
    /// Refuses stale or conflicting requests and transitions when the record
    /// cannot advance.
    pub fn abort(
        self,
        admission: Admission,
        generation: u64,
        owner: Identity,
        invocation: Nonce,
        storage: StorageId,
    ) -> Result<Self, Refusal> {
        self.require_launch(admission, generation, owner, invocation, storage)?;
        match self.phase {
            Phase::Preparing | Phase::Armed => self.advance(Phase::ReapAborted),
            Phase::Idle | Phase::ReapDead | Phase::ReapAborted => Ok(self),
        }
    }

    fn require_launch(
        self,
        admission: Admission,
        generation: u64,
        owner: Identity,
        invocation: Nonce,
        storage: StorageId,
    ) -> Result<Launch, Refusal> {
        let launch = self
            .match_launch(admission, owner, invocation, storage)?
            .ok_or(Refusal::Stale)?;
        if launch.generation != generation {
            return Err(Refusal::Conflict);
        }
        Ok(launch)
    }

    /// Allow cleanup after the caller proves exit of this owner incarnation.
    /// Exit observations for older generations leave the record unchanged.
    ///
    /// # Errors
    /// Fails if the record cannot advance to another revision.
    pub fn owner_exited(self, owner: Identity, generation: u64) -> Result<Self, Refusal> {
        if self
            .active()
            .is_some_and(|run| run.owner == owner && run.generation == generation)
            && matches!(self.phase, Phase::Preparing | Phase::Armed)
        {
            return self.advance(Phase::ReapDead);
        }
        Ok(self)
    }

    /// Allow the next admission after the caller has reconciled the payload.
    ///
    /// # Errors
    /// Refuses retirement outside cleanup or when no further revision is available.
    pub fn retire(self) -> Result<Self, Refusal> {
        if !matches!(self.phase, Phase::ReapDead | Phase::ReapAborted) {
            return Err(Refusal::Conflict);
        }
        self.advance(Phase::Idle)
    }

    /// Encode a fixed-size checked record that the forked monitor can read without allocating.
    pub fn encode(self) -> [u8; RECORD_LEN] {
        let mut bytes = [0; RECORD_LEN];
        let (body, checksum) = bytes.split_at_mut(BODY);
        let mut out = Encoder(body);
        out.put(MAGIC);
        out.put(VERSION);
        out.put(self.epoch);
        out.put(self.binding);
        out.number(self.revision);
        out.number(self.phase as u64);
        if let Some(run) = self.launch {
            out.put(run.admission.attempt);
            out.number(run.admission.revision);
            out.number(run.generation);
            out.number(u64::from(run.owner.pid));
            out.number(run.owner.start);
            out.number(run.monitor.map_or(0, |monitor| u64::from(monitor.pid)));
            out.number(run.monitor.map_or(0, |monitor| monitor.start));
            out.number(run.storage.device);
            out.number(run.storage.inode);
            out.number(run.storage.mount);
            out.put(run.invocation);
        }
        checksum.copy_from_slice(&Sha256::digest(body));
        bytes
    }

    /// Decode a complete, versioned and structurally valid ownership record.
    pub fn decode(bytes: &[u8; RECORD_LEN]) -> Option<Self> {
        let (body, checksum) = bytes.split_at(BODY);
        if &Sha256::digest(body)[..] != checksum {
            return None;
        }
        let mut input = Decoder(body);
        if input.take()? != MAGIC || input.take()? != VERSION {
            return None;
        }
        let epoch = input.take()?;
        let binding = input.take()?;
        let revision = input.number()?;
        let phase = match input.number()? {
            0 => Phase::Idle,
            1 => Phase::Preparing,
            2 => Phase::Armed,
            3 => Phase::ReapDead,
            4 => Phase::ReapAborted,
            _ => return None,
        };
        let tail = input.0;
        let launch = if revision == 0 && phase == Phase::Idle && tail.iter().all(|&b| b == 0) {
            None
        } else {
            let attempt = input.take()?;
            let admission_revision = input.number()?;
            let generation = input.number()?;
            let owner = input.identity()??;
            let monitor = input.identity()?;
            let storage = StorageId {
                device: input.number()?,
                inode: input.number()?,
                mount: input.number()?,
            };
            let invocation = input.take()?;
            if admission_revision.checked_add(1) != Some(generation)
                || generation > revision
                || (phase == Phase::Preparing && (generation != revision || monitor.is_some()))
                || (phase == Phase::Armed && monitor.is_none())
                || monitor == Some(owner)
            {
                return None;
            }
            Some(Launch {
                admission: Admission {
                    epoch,
                    attempt,
                    revision: admission_revision,
                },
                generation,
                owner,
                invocation,
                monitor,
                storage,
            })
        };
        Some(Self {
            epoch,
            binding,
            revision,
            phase,
            launch,
        })
    }
}

struct Encoder<'buffer>(&'buffer mut [u8]);

impl Encoder<'_> {
    fn put<const N: usize>(&mut self, value: [u8; N]) {
        let (head, tail) = std::mem::take(&mut self.0).split_at_mut(N);
        head.copy_from_slice(&value);
        self.0 = tail;
    }

    fn number(&mut self, value: u64) {
        self.put(value.to_le_bytes());
    }
}

struct Decoder<'buffer>(&'buffer [u8]);

impl Decoder<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, tail) = self.0.split_first_chunk()?;
        self.0 = tail;
        Some(*head)
    }

    fn number(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take()?))
    }

    fn identity(&mut self) -> Option<Option<Identity>> {
        let pid = u32::try_from(self.number()?).ok()?;
        let start = self.number()?;
        match (pid, start) {
            (0, 0) => Some(None),
            (1..=0x7fff_ffff, 1..) => Some(Some(Identity { pid, start })),
            _ => None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const OWNER: Identity = Identity { pid: 12, start: 44 };
    const MONITOR: Identity = Identity { pid: 13, start: 45 };
    const INVOCATION: Nonce = [5; 16];
    const STORAGE: StorageId = StorageId {
        device: 1,
        inode: 2,
        mount: 3,
    };

    fn admission(revision: u64, nonce: u8) -> Admission {
        Admission {
            epoch: [1; 16],
            attempt: [nonce; 16],
            revision,
        }
    }

    #[test]
    fn lost_replies_reuse_the_same_grant_arming_and_terminal_receipt() {
        let initial = Record::new([1; 16], [2; 32]);
        let first = admission(0, 3);
        let preparing = initial.begin(first, OWNER, INVOCATION, STORAGE).unwrap();
        assert_eq!(
            preparing.begin(first, OWNER, INVOCATION, STORAGE),
            Ok(preparing)
        );
        assert_eq!(
            preparing.begin(admission(0, 4), OWNER, INVOCATION, STORAGE),
            Err(Refusal::Busy)
        );
        assert_eq!(
            preparing.ready(first, 1, OWNER, [6; 16], MONITOR, STORAGE),
            Err(Refusal::Conflict)
        );
        let armed = preparing
            .ready(first, 1, OWNER, INVOCATION, MONITOR, STORAGE)
            .unwrap();
        assert_eq!(
            armed.ready(first, 1, OWNER, INVOCATION, MONITOR, STORAGE),
            Ok(armed)
        );
        let aborted = armed.abort(first, 1, OWNER, INVOCATION, STORAGE).unwrap();
        assert_eq!(
            aborted.ready(first, 1, OWNER, INVOCATION, MONITOR, STORAGE),
            Err(Refusal::Closed)
        );
        let closed = aborted.retire().unwrap();
        assert_eq!(
            closed.abort(first, 1, OWNER, INVOCATION, STORAGE),
            Ok(closed)
        );
        assert_eq!(
            closed.begin(first, OWNER, INVOCATION, STORAGE),
            Err(Refusal::Closed)
        );
        for record in [initial, preparing, armed, aborted, closed] {
            assert_eq!(Record::decode(&record.encode()), Some(record));
        }
    }

    #[test]
    fn stale_attempts_and_exit_events_cannot_reopen_or_retire_replacements() {
        let initial = Record::new([1; 16], [2; 32]);
        let first = admission(0, 3);
        let preparing = initial.begin(first, OWNER, INVOCATION, STORAGE).unwrap();
        let dead = preparing.owner_exited(OWNER, 1).unwrap();
        let retired = dead.retire().unwrap();
        let next = admission(retired.revision, 4);
        let newer = retired.begin(next, MONITOR, INVOCATION, STORAGE).unwrap();
        assert_eq!(
            newer.abort(first, 1, OWNER, INVOCATION, STORAGE),
            Err(Refusal::Stale)
        );
        assert_eq!(newer.owner_exited(OWNER, 1), Ok(newer));
        let newer_generation = newer.active().unwrap().generation;
        let retired_again = newer
            .owner_exited(MONITOR, newer_generation)
            .unwrap()
            .retire()
            .unwrap();
        assert_eq!(
            retired_again.begin(first, OWNER, INVOCATION, STORAGE),
            Err(Refusal::Stale)
        );
    }

    #[test]
    fn a_corrupt_record_cannot_supply_ownership() {
        let mut bytes = Record::new([1; 16], [2; 32]).encode();
        bytes[20] ^= 1;
        assert_eq!(Record::decode(&bytes), None);
    }
}
