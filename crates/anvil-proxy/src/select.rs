//! Which server takes a request: the normal servers while any is usable, else the backups.

/// Which tier a choice came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tier {
    Normal,
    Backup,
}

/// The server for one request, as its position in the configured server list. `normal`
/// and `backups` are those positions by tier, in listed order; `start` is the pool's
/// round-robin counter for this request. Normal servers: round-robin over `normal`,
/// skipping those that are not `usable`. None usable: the first usable backup in listed
/// order, or round-robin over `backups` when `all_backups`. None at all: `None`.
/// `usable` is asked only as far as the walk goes. No allocation.
pub(crate) fn choose(
    normal: &[usize],
    backups: &[usize],
    start: usize,
    all_backups: bool,
    usable: impl Fn(usize) -> bool,
) -> Option<(usize, Tier)> {
    if let Some(i) = rotate(normal, start, &usable) {
        return Some((i, Tier::Normal));
    }
    let i = if all_backups {
        rotate(backups, start, &usable)
    } else {
        backups.iter().copied().find(|&i| usable(i))
    };
    i.map(|i| (i, Tier::Backup))
}

/// The first usable index of `tier`, walking from `start % len` and wrapping once.
fn rotate(tier: &[usize], start: usize, usable: &impl Fn(usize) -> bool) -> Option<usize> {
    let n = tier.len();
    if n == 0 {
        return None;
    }
    let first = start % n;
    (0..n).map(|k| tier[(first + k) % n]).find(|&i| usable(i))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// Positions by tier, from each server's role (`true` = backup).
    fn tiers(backup: &[bool]) -> (Vec<usize>, Vec<usize>) {
        (0..backup.len()).partition(|&i| !backup[i])
    }

    /// How many of `starts` requests each server takes.
    fn counts(backup: &[bool], up: &[bool], starts: usize, all_backups: bool) -> Vec<usize> {
        let (normal, backups) = tiers(backup);
        let mut n = vec![0; backup.len()];
        for start in 0..starts {
            let (i, _) = choose(&normal, &backups, start, all_backups, |i| up[i]).unwrap();
            n[i] += 1;
        }
        n
    }

    /// Regression caught: a backup's slot in the rotation hands its turn to the next
    /// normal server, so `[A, B, backup C]` sends A two requests in three.
    #[test]
    fn a_backup_takes_no_turn_from_the_normal_servers() {
        let n = counts(&[false, false, true], &[true; 3], 600, false);
        assert_eq!(n, vec![300, 300, 0]);
    }

    #[test]
    fn all_backups_shares_evenly_over_the_backups() {
        let n = counts(
            &[false, true, true, true],
            &[false, true, true, true],
            600,
            true,
        );
        assert_eq!(n, vec![0, 200, 200, 200]);
    }

    #[test]
    fn a_down_normal_server_is_skipped_and_the_backup_idles() {
        let n = counts(
            &[false, false, false, true],
            &[true, false, true, true],
            600,
            false,
        );
        assert!(n[0] > 0 && n[2] > 0, "{n:?}");
        assert_eq!((n[1], n[3]), (0, 0), "{n:?}");
        assert_eq!(n[0] + n[2], 600);
    }

    #[test]
    fn falls_to_first_usable_backup_in_listed_order() {
        let (normal, backups) = tiers(&[false, true, true, true]);
        let up = [false, false, true, true];
        for start in 0..6 {
            assert_eq!(
                choose(&normal, &backups, start, false, |i| up[i]),
                Some((2, Tier::Backup))
            );
        }
    }

    #[test]
    fn all_backups_round_robins_over_usable_backups() {
        let (normal, backups) = tiers(&[false, true, true, true]);
        let up = [false, true, false, true];
        let picks: std::collections::BTreeSet<_> = (0..4)
            .map(|s| choose(&normal, &backups, s, true, |i| up[i]).unwrap().0)
            .collect();
        assert_eq!(picks, [1, 3].into_iter().collect());
    }

    #[test]
    fn one_usable_normal_server_wins_over_any_backup() {
        let (normal, backups) = tiers(&[true, false, false]);
        let up = [true, false, true];
        for start in 0..6 {
            assert_eq!(
                choose(&normal, &backups, start, true, |i| up[i]),
                Some((2, Tier::Normal))
            );
        }
    }

    #[test]
    fn nothing_usable_is_none() {
        let (normal, backups) = tiers(&[false, true]);
        assert_eq!(choose(&normal, &backups, 0, false, |_| false), None);
        assert_eq!(choose(&normal, &backups, 7, true, |_| false), None);
        assert_eq!(choose(&[], &[], 0, false, |_| true), None);
        assert_eq!(choose(&[], &[], 3, true, |_| true), None);
    }

    #[test]
    fn usable_is_asked_only_as_far_as_needed() {
        let (normal, backups) = tiers(&[false, false, false, true]);
        let asked = Cell::new(0);
        let usable = |_| {
            asked.set(asked.get() + 1);
            true
        };
        assert_eq!(
            choose(&normal, &backups, 1, false, usable),
            Some((1, Tier::Normal))
        );
        assert_eq!(asked.get(), 1);
    }

    /// Regression caught: a config with no backup routes differently from before backups
    /// existed.
    #[test]
    fn without_backups_it_is_todays_rule() {
        // today: (0..n).map(|k| (start + k) % n).find(usable)
        let up = [true, false, true, false, true];
        let (normal, backups) = tiers(&[false; 5]);
        assert!(backups.is_empty());
        for start in 0..9 {
            let old = (0..5).map(|k| (start + k) % 5).find(|&i| up[i]);
            assert_eq!(
                choose(&normal, &backups, start, false, |i| up[i]).map(|p| p.0),
                old
            );
            assert_eq!(
                choose(&normal, &backups, start, true, |i| up[i]).map(|p| p.0),
                old
            );
        }
    }
}
