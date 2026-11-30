use std::{fmt, num::NonZeroU32};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplayError {
    Duplicate,
    TooOld,
    CounterExhausted,
}

impl fmt::Display for ReplayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Duplicate => "counter is a duplicate",
            Self::TooOld => "counter is outside the replay window",
            Self::CounterExhausted => "counter space is exhausted",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for ReplayError {}

pub struct ReplayWindow {
    highest: Option<u64>,
    window_size: u64,
    bitmap: Vec<u64>,
}

impl ReplayWindow {
    pub fn new(window_size: NonZeroU32) -> Self {
        let window_size = u64::from(window_size.get());
        let words = window_size.div_ceil(64) as usize;
        Self {
            highest: None,
            window_size,
            bitmap: vec![0; words],
        }
    }

    /// Returns a rejection hint without changing the window. `Ok` is not authentication.
    pub fn check(&self, counter: u64) -> Result<(), ReplayError> {
        if counter == u64::MAX {
            return Err(ReplayError::CounterExhausted);
        }

        let Some(highest) = self.highest else {
            return Ok(());
        };
        if counter > highest {
            return Ok(());
        }

        let age = highest - counter;
        if age >= self.window_size {
            return Err(ReplayError::TooOld);
        }
        if self.is_marked(counter) {
            return Err(ReplayError::Duplicate);
        }
        Ok(())
    }

    /// Marks a counter only after its frame has been authenticated successfully.
    pub fn check_and_mark(&mut self, counter: u64) -> Result<(), ReplayError> {
        self.check(counter)?;

        match self.highest {
            Some(highest) if counter > highest => {
                let advance = counter - highest;
                if advance >= self.window_size {
                    self.bitmap.fill(0);
                } else {
                    for offset in 1..=advance {
                        self.clear(highest + offset);
                    }
                }
                self.highest = Some(counter);
            }
            None => self.highest = Some(counter),
            _ => {}
        }

        self.mark(counter);
        Ok(())
    }

    fn is_marked(&self, counter: u64) -> bool {
        let (word, mask) = self.location(counter);
        self.bitmap[word] & mask != 0
    }

    fn mark(&mut self, counter: u64) {
        let (word, mask) = self.location(counter);
        self.bitmap[word] |= mask;
    }

    fn clear(&mut self, counter: u64) {
        let (word, mask) = self.location(counter);
        self.bitmap[word] &= !mask;
    }

    fn location(&self, counter: u64) -> (usize, u64) {
        let bit = (counter % self.window_size) as usize;
        (bit / 64, 1_u64 << (bit % 64))
    }
}
