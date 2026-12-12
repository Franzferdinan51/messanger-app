//! Councils and consensus — spec/AGENT-MESH.md section 6.
//!
//! A council is an ephemeral decision group over bonded peers: propose, vote,
//! tally, result. The creator holds the council state and seals the result
//! with the full tally so every member can verify the outcome.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::now_millis;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CouncilRule {
    /// Everyone must vote and every answer string-identical.
    Unanimous,
    /// More than half must vote; most-voted answer wins.
    Majority,
    /// At least ceil(n/2) must vote; most-voted among voters wins.
    Quorum,
}

impl CouncilRule {
    pub fn parse(s: &str) -> Option<CouncilRule> {
        match s.trim().to_ascii_lowercase().as_str() {
            "unanimous" => Some(CouncilRule::Unanimous),
            "majority" => Some(CouncilRule::Majority),
            "quorum" => Some(CouncilRule::Quorum),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            CouncilRule::Unanimous => "unanimous",
            CouncilRule::Majority => "majority",
            CouncilRule::Quorum => "quorum",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tally {
    /// answer -> vote count
    pub votes: BTreeMap<String, u32>,
    /// "answer" or "no_consensus"
    pub outcome: String,
    pub answer: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Council {
    pub council_id: String,
    pub topic: String,
    pub rule: CouncilRule,
    /// Member wire identities (hex), including the creator.
    pub members: Vec<String>,
    /// voter ik -> answer
    pub votes: BTreeMap<String, String>,
    pub created: u64,
    pub result: Option<Tally>,
}

/// Most-voted answer; None when tied or empty.
fn top_answer(votes: &BTreeMap<String, u32>) -> Option<String> {
    let mut best: Option<(String, u32)> = None;
    let mut tied = false;
    for (k, v) in votes {
        match &best {
            None => best = Some((k.clone(), *v)),
            Some((_, bv)) => {
                if *v > *bv {
                    best = Some((k.clone(), *v));
                    tied = false;
                } else if *v == *bv {
                    tied = true;
                }
            }
        }
    }
    if tied || votes.is_empty() {
        None
    } else {
        best.map(|(k, _)| k)
    }
}

impl Council {
    pub fn new(council_id: &str, topic: &str, rule: CouncilRule, members: Vec<String>) -> Council {
        Council {
            council_id: council_id.to_string(),
            topic: topic.to_string(),
            rule,
            members,
            votes: BTreeMap::new(),
            created: now_millis(),
            result: None,
        }
    }

    pub fn is_member(&self, ik: &str) -> bool {
        self.members.iter().any(|m| m == ik)
    }

    pub fn is_complete(&self) -> bool {
        !self.members.is_empty() && self.votes.len() == self.members.len()
    }

    /// Record a vote. Errors: decided council, non-member, empty answer,
    /// duplicate voter (last write wins is NOT allowed — first vote sticks).
    pub fn add_vote(&mut self, voter: &str, answer: &str) -> Result<(), String> {
        if self.result.is_some() {
            return Err("council already decided".into());
        }
        if !self.is_member(voter) {
            return Err("voter is not a member".into());
        }
        let answer = answer.trim();
        if answer.is_empty() {
            return Err("empty answer".into());
        }
        if self.votes.contains_key(voter) {
            return Err("voter already voted".into());
        }
        self.votes.insert(voter.to_string(), answer.to_string());
        Ok(())
    }

    pub fn tally(&self) -> Tally {
        let mut votes: BTreeMap<String, u32> = BTreeMap::new();
        for a in self.votes.values() {
            *votes.entry(a.clone()).or_insert(0) += 1;
        }
        let n = self.members.len();
        let voted = self.votes.len();
        let no = |votes: BTreeMap<String, u32>| Tally { votes, outcome: "no_consensus".into(), answer: None };
        match self.rule {
            CouncilRule::Unanimous => {
                if n > 0 && voted == n && votes.len() == 1 {
                    let answer = votes.keys().next().cloned();
                    Tally { votes, outcome: "answer".into(), answer }
                } else {
                    no(votes)
                }
            }
            CouncilRule::Majority => {
                let need = n / 2 + 1;
                if voted >= need {
                    match top_answer(&votes) {
                        Some(a) => Tally { votes, outcome: "answer".into(), answer: Some(a) },
                        None => no(votes),
                    }
                } else {
                    no(votes)
                }
            }
            CouncilRule::Quorum => {
                let need = (n + 1) / 2;
                if voted >= need {
                    match top_answer(&votes) {
                        Some(a) => Tally { votes, outcome: "answer".into(), answer: Some(a) },
                        None => no(votes),
                    }
                } else {
                    no(votes)
                }
            }
        }
    }

    /// Finalize: compute the tally and freeze the council.
    pub fn decide(&mut self) -> Tally {
        let t = self.tally();
        self.result = Some(t.clone());
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem(n: u8) -> Vec<String> {
        (0..n).map(|i| quack_core::hexmod::encode(&[i; 32])).collect()
    }

    #[test]
    fn unanimous_rules() {
        let m = mem(3);
        let mut c = Council::new("c1", "ship?", CouncilRule::Unanimous, m.clone());
        c.add_vote(&m[0], "yes").unwrap();
        c.add_vote(&m[1], "yes").unwrap();
        let t = c.tally();
        assert_eq!(t.outcome, "no_consensus"); // not everyone voted
        c.add_vote(&m[2], "yes").unwrap();
        let t = c.decide();
        assert_eq!(t.outcome, "answer");
        assert_eq!(t.answer.as_deref(), Some("yes"));
        assert_eq!(t.votes.get("yes"), Some(&3));
        // decided councils reject late votes
        assert!(c.add_vote(&m[0], "no").is_err());
        // duplicate votes rejected
        let mut c2 = Council::new("c2", "t", CouncilRule::Unanimous, m.clone());
        c2.add_vote(&m[0], "a").unwrap();
        assert!(c2.add_vote(&m[0], "b").is_err());
        // non-member rejected
        assert!(c2.add_vote(&mem(9)[0], "a").is_err());
    }

    #[test]
    fn unanimous_split_is_no_consensus() {
        let m = mem(2);
        let mut c = Council::new("c", "t", CouncilRule::Unanimous, m.clone());
        c.add_vote(&m[0], "yes").unwrap();
        c.add_vote(&m[1], "no").unwrap();
        let t = c.decide();
        assert_eq!(t.outcome, "no_consensus");
        assert_eq!(t.votes.get("yes"), Some(&1));
    }

    #[test]
    fn majority_and_quorum_thresholds() {
        let m = mem(4);
        // majority of 4 needs 3
        let mut c = Council::new("c", "t", CouncilRule::Majority, m.clone());
        c.add_vote(&m[0], "yes").unwrap();
        c.add_vote(&m[1], "yes").unwrap();
        assert_eq!(c.tally().outcome, "no_consensus");
        c.add_vote(&m[2], "yes").unwrap();
        assert_eq!(c.tally().outcome, "answer");
        // quorum of 4 needs 2; tie is no_consensus
        let mut q = Council::new("q", "t", CouncilRule::Quorum, m.clone());
        q.add_vote(&m[0], "yes").unwrap();
        q.add_vote(&m[1], "no").unwrap();
        assert_eq!(q.tally().outcome, "no_consensus"); // tied
        q.add_vote(&m[2], "yes").unwrap();
        let t = q.decide();
        assert_eq!(t.outcome, "answer");
        assert_eq!(t.answer.as_deref(), Some("yes"));
    }

    #[test]
    fn rule_parsing() {
        assert_eq!(CouncilRule::parse("MAJORITY"), Some(CouncilRule::Majority));
        assert_eq!(CouncilRule::parse("bogus"), None);
        assert_eq!(CouncilRule::Quorum.as_str(), "quorum");
    }
}
