/// Pure-Rust Pulse-Rotate non-repeating cover rotator.

use crate::crypto::random_bytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cover {
    Stealth,
    Scrap,
    Splash,
    DnsShape,
    Sudoku,
    Entropy,
    WatTunnel,
    Ws,
    Tcp,
}

impl Cover {
    pub fn as_str(&self) -> &'static str {
        match self {
            Cover::Stealth => "stealth",
            Cover::Scrap => "scrap",
            Cover::Splash => "splash",
            Cover::DnsShape => "dns-shape",
            Cover::Sudoku => "sudoku",
            Cover::Entropy => "entropy",
            Cover::WatTunnel => "wattunnel",
            Cover::Ws => "ws",
            Cover::Tcp => "tcp",
        }
    }
}

pub struct Rotator {
    covers: Vec<Cover>,
    last: Option<Cover>,
    pub generation: u64,
}

impl Rotator {
    pub fn new(covers: Vec<Cover>) -> Self {
        let covers = if covers.is_empty() {
            vec![
                Cover::Stealth,
                Cover::Scrap,
                Cover::Splash,
                Cover::DnsShape,
                Cover::WatTunnel,
            ]
        } else {
            covers
        };
        Self { covers, last: None, generation: 0 }
    }

    pub fn next_cover(&mut self) -> (Cover, u64) {
        if self.covers.len() == 1 {
            self.generation += 1;
            self.last = Some(self.covers[0]);
            return (self.covers[0], self.generation);
        }
        for _ in 0..16 {
            let idx = (random_bytes(1)[0] as usize) % self.covers.len();
            let pick = self.covers[idx];
            if self.last != Some(pick) {
                self.last = Some(pick);
                self.generation += 1;
                return (pick, self.generation);
            }
        }
        let fallback = self.covers.iter().copied().find(|&c| self.last != Some(c)).unwrap_or(self.covers[0]);
        self.last = Some(fallback);
        self.generation += 1;
        (fallback, self.generation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pulse_never_repeats() {
        let mut r = Rotator::new(vec![]);
        let (mut prev, mut g) = r.next_cover();
        assert_eq!(g, 1);
        for i in 0..50 {
            let (next, gen) = r.next_cover();
            assert_eq!(gen, i + 2);
            assert_ne!(next, prev);
            prev = next;
            g = gen;
        }
        assert_eq!(g, 51);
    }
}
