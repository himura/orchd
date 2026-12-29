//! ポリシーの型、読み込み、検証、判定。I/O を持たず、同じ入力には必ず同じ結果を返す。

mod document;
mod egress;

pub use document::{Agent, Policy, PolicyError, Resources, Runtime};
pub use egress::{AllowRule, Credential, Denial, Destination, EgressRules};

/// 操作の扱い。後ろの値ほど厳しい。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// 自動で許可する。
    Auto,
    /// 人の承認を必要とする。
    Approve,
    /// 常に拒否する。
    Deny,
}

impl Tier {
    /// 1つのリクエストに含まれる操作の判定を、最も厳しいものにまとめる。
    ///
    /// ポリシーに載っていない操作は `None` で渡し、拒否として扱う。
    /// 操作が1つもない場合も拒否する。
    pub fn strictest(tiers: impl IntoIterator<Item = Option<Tier>>) -> Tier {
        tiers
            .into_iter()
            .map(|tier| tier.unwrap_or(Tier::Deny))
            .max()
            .unwrap_or(Tier::Deny)
    }
}

#[cfg(test)]
mod tests {
    use super::Tier::{self, Approve, Auto, Deny};

    #[test]
    fn strictest_tier_wins_regardless_of_order() {
        let cases = [
            (vec![Some(Auto)], Auto),
            (vec![Some(Auto), Some(Approve)], Approve),
            (vec![Some(Approve), Some(Auto)], Approve),
            (vec![Some(Deny), Some(Approve), Some(Auto)], Deny),
        ];
        for (input, expected) in cases {
            assert_eq!(Tier::strictest(input.clone()), expected, "{input:?}");
        }
    }

    #[test]
    fn unknown_operation_is_denied() {
        assert_eq!(Tier::strictest([None]), Deny);
        assert_eq!(Tier::strictest([Some(Auto), None]), Deny);
    }

    #[test]
    fn empty_request_is_denied() {
        assert_eq!(Tier::strictest([]), Deny);
    }
}
