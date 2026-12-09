//! Which server takes a request: the normal servers while any is usable, else the backups.

/// One server as the chooser sees it.
#[derive(Clone, Copy)]
pub(crate) struct Candidate {
    pub usable: bool,
    pub backup: bool,
}

/// Which tier a choice came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tier {
    Normal,
    Backup,
}

/// The server for one request. `start` is the pool's round-robin counter for this request.
/// Normal servers: round-robin over the usable ones. None usable: the first usable backup in
/// listed order, or round-robin over usable backups when `all_backups`. None at all: `None`.
pub(crate) fn choose(
    servers: &[Candidate],
    start: usize,
    all_backups: bool,
) -> Option<(usize, Tier)> {
    let n = servers.len();
    let scan = |backup: bool| {
        (0..n)
            .map(|k| start.wrapping_add(k) % n)
            .find(|&i| servers[i].usable && servers[i].backup == backup)
    };
    if let Some(i) = scan(false) {
        return Some((i, Tier::Normal));
    }
    let i = if all_backups {
        scan(true)
    } else {
        servers.iter().position(|s| s.usable && s.backup)
    };
    i.map(|i| (i, Tier::Backup))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(usable: bool, backup: bool) -> Candidate {
        Candidate { usable, backup }
    }

    #[test]
    fn normal_servers_round_robin_and_skip_backups() {
        let s = [c(true, false), c(true, true), c(true, false)];
        let picks: Vec<_> = (0..4).map(|i| choose(&s, i, false).unwrap()).collect();
        assert!(picks.iter().all(|&(i, t)| t == Tier::Normal && i != 1));
        assert_eq!(picks.iter().filter(|p| p.0 == 0).count(), 2);
        assert_eq!(picks.iter().filter(|p| p.0 == 2).count(), 2);
    }

    #[test]
    fn falls_to_first_usable_backup_in_listed_order() {
        let s = [
            c(false, false),
            c(false, true),
            c(true, true),
            c(true, true),
        ];
        for start in 0..6 {
            assert_eq!(choose(&s, start, false), Some((2, Tier::Backup)));
        }
    }

    #[test]
    fn all_backups_round_robins_over_usable_backups() {
        let s = [
            c(false, false),
            c(true, true),
            c(false, true),
            c(true, true),
        ];
        let picks: std::collections::BTreeSet<_> =
            (0..4).map(|i| choose(&s, i, true).unwrap().0).collect();
        assert_eq!(picks, [1, 3].into_iter().collect());
    }

    #[test]
    fn one_usable_normal_server_wins_over_any_backup() {
        let s = [c(true, true), c(false, false), c(true, false)];
        for start in 0..6 {
            assert_eq!(choose(&s, start, true), Some((2, Tier::Normal)));
        }
    }

    #[test]
    fn nothing_usable_is_none() {
        assert_eq!(choose(&[c(false, false), c(false, true)], 0, false), None);
        assert_eq!(choose(&[], 0, false), None);
    }

    #[test]
    fn without_backups_it_is_todays_rule() {
        // today: (0..n).map(|k| (start + k) % n).find(usable)
        let s = [c(true, false), c(false, false), c(true, false)];
        for start in 0..9 {
            let old = (0..3).map(|k| (start + k) % 3).find(|&i| s[i].usable);
            assert_eq!(choose(&s, start, false).map(|p| p.0), old);
        }
    }
}
