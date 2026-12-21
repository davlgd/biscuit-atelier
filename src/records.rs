//! Compact, versioned storage shared with main/records.h.
const MAX_IDS: usize = 16;
pub const BLOB: usize = 2 + MAX_IDS * (2 + 104);

#[derive(Clone, Copy)]
pub(super) struct Records {
    data: [u8; BLOB],
    used: usize,
}

fn valid(tag: u8, len: usize) -> bool {
    matches!((tag, len), (0, 64) | (1, 8..=72) | (2, 8..=104))
}
impl Records {
    pub fn empty() -> Self {
        let mut data = [0; BLOB];
        data[0] = 2;
        Self { data, used: 2 }
    }
    pub fn decode(blob: &[u8]) -> Option<Self> {
        let &[version @ (1 | 2), count, ref rest @ ..] = blob else {
            return None;
        };
        if usize::from(count) > MAX_IDS {
            return None;
        }
        let mut bytes = rest;
        let mut records = Self::empty();
        for _ in 0..count {
            let (tag, len) = if version == 1 {
                (0, 64)
            } else {
                let ([tag, len], rest) = bytes.split_first_chunk::<2>()?;
                bytes = rest;
                (*tag, usize::from(*len))
            };
            let (id, remaining) = bytes.split_at_checked(len)?;
            records.append(tag, id)?;
            bytes = remaining;
        }
        bytes.is_empty().then_some(records)
    }
    pub fn count(&self) -> u8 {
        self.data[1]
    }
    pub fn bytes(&self) -> &[u8] {
        &self.data[..self.used]
    }
    pub fn append(&mut self, tag: u8, id: &[u8]) -> Option<()> {
        if usize::from(self.count()) >= MAX_IDS || !valid(tag, id.len()) {
            return None;
        }
        let end = self.used + 2 + id.len();
        let entry = self.data.get_mut(self.used..end)?;
        entry[0] = tag;
        entry[1] = u8::try_from(id.len()).ok()?;
        entry[2..].copy_from_slice(id);
        self.data[1] += 1;
        self.used = end;
        Some(())
    }
    pub fn matching<'a, 'b>(
        &'a self,
        tag: u8,
        out: &'b mut [&'a [u8]; MAX_IDS],
    ) -> Option<&'b [&'a [u8]]> {
        let mut bytes = &self.bytes()[2..];
        let mut used = 0;
        for _ in 0..self.count() {
            let ([alg, len], rest) = bytes.split_first_chunk::<2>()?;
            let (id, tail) = rest.split_at_checked(usize::from(*len))?;
            if *alg == tag {
                *out.get_mut(used)? = id;
                used += 1;
            }
            bytes = tail;
        }
        bytes.is_empty().then_some(&out[..used])
    }
}
