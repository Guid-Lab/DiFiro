//! Measurements belong to one phase of one category.
use difiro::evidence::State;
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct Queue {
    pub rows: Vec<Option<State>>,
    pub missing: Vec<usize>,
}

impl Queue {
    pub fn new(count: usize) -> Self {
        Self {
            rows: vec![None; count],
            missing: vec![0; count],
        }
    }

    pub fn finish(&mut self, row: usize, state: State) -> State {
        let state = if state == State::Collected && self.missing[row] > 0 {
            State::Partial
        } else {
            state
        };
        *self.rows[row].get_or_insert(state)
    }

    pub fn counts(&self) -> (usize, usize) {
        let mut finished = 0;
        let mut complete = 0;
        for s in self.rows.iter().flatten() {
            finished += usize::from(*s != State::NotCollected);
            complete += usize::from(*s == State::Collected);
        }
        (finished, complete)
    }
}

pub(super) struct Meter {
    start: Instant,
    last: Instant,
    sample: usize,
    rate: f64,
    stable: usize,
    done: usize,
    pub total: Option<usize>,
    unit: &'static str,
}

impl Default for Meter {
    fn default() -> Self {
        Self::new(Instant::now())
    }
}

fn duration(n: u64) -> String {
    if n < 60 {
        format!("{n}s")
    } else if n < 3600 {
        format!("{}m {:02}s", n / 60, n % 60)
    } else {
        format!("{}h {:02}m", n / 3600, n / 60 % 60)
    }
}

impl Meter {
    pub fn new(now: Instant) -> Self {
        Self {
            start: now,
            last: now,
            sample: 0,
            rate: 0.,
            stable: 0,
            done: 0,
            total: None,
            unit: "",
        }
    }
    pub fn update(&mut self, now: Instant, done: usize, total: Option<usize>, unit: &'static str) {
        let total = total.filter(|n| *n > 0 && done <= *n);
        if self.unit != unit || total != self.total || done < self.done {
            let start = self.start;
            *self = Self::new(now);
            self.start = start;
            self.unit = unit;
            self.total = total;
            self.sample = done;
        }
        self.done = done;
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        if done > self.sample && elapsed >= 0.5 {
            let rate = (done - self.sample) as f64 / elapsed;
            if elapsed > 5. || !(0.5..=2.).contains(&(rate / self.rate)) {
                self.rate = rate;
                self.stable = 1;
            } else {
                self.rate = self.rate * 0.65 + rate * 0.35;
                self.stable += 1;
            }
            self.sample = done;
            self.last = now;
        }
    }

    pub fn position(&self) -> Option<usize> {
        self.total
            .map(|n| ((self.done as u128 * 1000) / n as u128) as usize)
    }

    pub fn text(&self, now: Instant) -> String {
        let stale = now.saturating_duration_since(self.last) > Duration::from_secs(5);
        let mut text = match self.total {
            Some(n) => format!("{} / {n} {}   ·   ", self.done, self.unit),
            None if !self.unit.is_empty() => format!("{} {}   ·   ", self.done, self.unit),
            _ => String::new(),
        };
        let left = match self.total {
            Some(n) if self.done == n => "Finishing".into(),
            Some(_) if stale => "Time unknown".into(),
            Some(n) if self.stable >= 2 => {
                let seconds = ((n - self.done) as f64 / self.rate).ceil() as u64;
                format!(
                    "About {} left in this {}",
                    duration(seconds.max(1)),
                    if self.unit == "bytes" { "file" } else { "step" }
                )
            }
            Some(_) => "Estimating…".into(),
            None => "Time unknown".into(),
        };
        text += &format!(
            "{left}   ·   {} elapsed",
            duration(now.saturating_duration_since(self.start).as_secs())
        );
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_completed_rows_count_once() {
        let mut q = Queue::new(5);
        q.missing[4] = 1;
        for (i, s) in [
            (4, State::Collected),
            (1, State::Partial),
            (2, State::NotCollected),
            (0, State::Failed),
            (3, State::Collected),
            (1, State::Collected),
        ] {
            q.finish(i, s);
        }
        assert_eq!(q.counts(), (4, 1));
        assert_eq!(q.rows[4], Some(State::Partial));
    }
    #[test]
    fn rate_is_local_and_expires() {
        let start = Instant::now();
        let at = |n| start + Duration::from_secs(n);
        let mut m = Meter::new(start);
        assert!(m.text(start).contains("Time unknown"));
        for n in 0..=72 {
            m.update(at(n), n as usize * 100, Some(12000), "files");
        }
        assert_eq!(m.position(), Some(600));
        assert!(m.text(at(72)).contains("About 48s left"));
        assert!(m.text(at(78)).contains("Time unknown"));
        m.update(at(79), 7300, Some(12000), "files");
        assert!(!m.text(at(79)).contains("left"));
        m.update(at(80), 0, Some(44), "processes");
        assert!(m.text(at(80)).contains("Estimating"));
        m.update(at(81), 45, Some(44), "processes");
        assert_eq!(m.position(), None);
        m.update(at(82), 100, None, "files");
        assert!(m.text(at(82)).contains("100 files"));
        m.update(at(83), 30, Some(30), "files");
        assert!(m.text(at(83)).contains("Finishing"));
    }
}
