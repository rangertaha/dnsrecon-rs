//! A small worker pool that hands results back in input order, so output
//! is the same from run to run however the threads are scheduled.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;

/// Runs `work` on every item with up to `threads` threads and calls `each`
/// on the calling thread with each result, in the order of `items`, as soon
/// as the results before it are done.
pub fn ordered<T, R>(
    items: &[T],
    threads: usize,
    work: impl Fn(&T) -> R + Sync,
    mut each: impl FnMut(usize, R),
) where
    T: Sync,
    R: Send,
{
    if items.is_empty() {
        return;
    }
    let threads = threads.clamp(1, items.len());
    let next = AtomicUsize::new(0);
    let (tx, rx) = mpsc::channel::<(usize, R)>();
    std::thread::scope(|s| {
        for _ in 0..threads {
            let tx = tx.clone();
            let next = &next;
            let work = &work;
            s.spawn(move || {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= items.len() {
                        break;
                    }
                    if tx.send((i, work(&items[i]))).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        let mut pending: BTreeMap<usize, R> = BTreeMap::new();
        let mut want = 0;
        for (i, r) in rx {
            pending.insert(i, r);
            while let Some(r) = pending.remove(&want) {
                each(want, r);
                want += 1;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn results_come_back_in_order() {
        let items: Vec<u64> = (0..50).collect();
        let mut got = Vec::new();
        ordered(
            &items,
            8,
            |&i| {
                // Later items finish first.
                std::thread::sleep(Duration::from_micros((50 - i) * 100));
                i * 2
            },
            |idx, r| got.push((idx, r)),
        );
        let want: Vec<(usize, u64)> = (0..50).map(|i| (i as usize, i * 2)).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn empty_and_single_thread() {
        let mut n = 0;
        ordered(&[] as &[u8], 4, |_| 1, |_, _: i32| n += 1);
        assert_eq!(n, 0);
        ordered(&[1, 2, 3], 0, |x| x + 1, |_, r| n += r);
        assert_eq!(n, 9);
    }
}
