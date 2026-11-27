use serde::{Deserialize, Serialize};
use std::fmt;

macro_rules! string_id {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl $name {
            pub fn new(s: impl Into<String>) -> Self {
                Self(s.into())
            }
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

string_id!(CrateId);
string_id!(TargetId);
string_id!(InstanceId);

/// 演化轮次，从 1 开始；目录名用 4 位补零（round-0001）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RoundId(pub u32);

impl RoundId {
    pub fn first() -> Self {
        Self(1)
    }
    pub fn next(self) -> Self {
        Self(self.0 + 1)
    }
    pub fn dir_name(self) -> String {
        format!("round-{:04}", self.0)
    }
}

impl fmt::Display for RoundId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_dir_name_is_padded() {
        assert_eq!(RoundId(7).dir_name(), "round-0007");
        assert_eq!(RoundId::first().next().dir_name(), "round-0002");
    }
}
