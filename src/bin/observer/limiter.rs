//! Per-source record budget, so one address cannot rotate everyone else's
//! records out of the bounded journal. Fixed memory: a direct-mapped table.
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::IpAddr;

const SLOTS: usize = 4096;

#[derive(Clone, Copy)]
struct Entry {
    source: Option<(IpAddr, bool)>,
    minute: u64,
    count: u32,
}

#[derive(PartialEq, Debug)]
pub enum Admit {
    /// Write the record.
    Yes,
    /// Budget just ran out: write one marker record instead.
    Marker,
    /// Over budget for this minute: write nothing.
    No,
}

pub struct Limiter {
    table: Vec<Entry>,
    /// Randomly keyed, so sources cannot be chosen to collide on purpose.
    keys: RandomState,
    limit: u32,
}

impl Limiter {
    pub fn new(limit: u32) -> Self {
        Self { table: vec![Entry { source: None, minute: 0, count: 0 }; SLOTS], keys: RandomState::new(), limit }
    }

    /// Logins are counted apart, so that a burst of empty connections cannot
    /// use up the budget and hide the one attempt that matters.
    pub fn admit(&mut self, source: IpAddr, login: bool, minute: u64) -> Admit {
        let source = (source, login);
        if self.limit == 0 {
            return Admit::Yes;
        }
        let slot = (self.keys.hash_one(source) as usize) % SLOTS;
        let entry = &mut self.table[slot];
        if entry.source != Some(source) || entry.minute != minute {
            *entry = Entry { source: Some(source), minute, count: 0 };
        }
        entry.count = entry.count.saturating_add(1);
        match entry.count {
            n if n <= self.limit => Admit::Yes,
            n if n == self.limit + 1 => Admit::Marker,
            _ => Admit::No,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_is_per_source_and_per_minute() {
        let mut limiter = Limiter::new(2);
        let (a, b): (IpAddr, IpAddr) = ("203.0.113.1".parse().unwrap(), "2001:db8::2".parse().unwrap());
        assert_eq!([limiter.admit(a, false, 1), limiter.admit(a, false, 1)], [Admit::Yes, Admit::Yes]);
        assert_eq!([limiter.admit(a, false, 1), limiter.admit(a, false, 1)], [Admit::Marker, Admit::No]);
        assert_eq!(limiter.admit(a, true, 1), Admit::Yes, "a flood does not hide a login");
        assert_eq!(limiter.admit(b, false, 1), Admit::Yes);
        assert_eq!(limiter.admit(a, false, 2), Admit::Yes);
        let mut unlimited = Limiter::new(0);
        assert!((0..1000).all(|_| unlimited.admit(a, false, 1) == Admit::Yes));
    }
}
