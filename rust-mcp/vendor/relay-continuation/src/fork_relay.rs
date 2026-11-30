//! When to relay a Claude Code session in place through the mod's cache-warm fork.
//!
//! Same integer EOQ law as `completion::optimum`, fed by what the mod observes
//! itself: one usage row per main-loop request, the model, the measured cost of
//! the previous fork relay (or a forecast before the first one), the size the
//! conversation drops to after a relay, and the native emergency trigger.
use crate::pricing::{reference_rates, Provider};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
pub struct Request { pub input: u64, pub read: u64, pub write: u64, pub output: u64 }
impl Request { fn context(&self) -> u64 { self.input + self.read + self.write } }

#[derive(Debug, Clone, Deserialize)]
pub struct ForkInput {
    pub model: String,
    pub requests: Vec<Request>,
    /// Measured full cost of the previous fork relay in USD (fork request plus the
    /// first successor request's cache rebuild); absent before the first one.
    #[serde(default)] pub restoration_usd: Option<f64>,
    /// The same, as measured usage rows (the fork request, then the successor's
    /// first request); priced here with the model's rates. Wins over `restoration_usd`.
    #[serde(default)] pub restoration: Option<Vec<Request>>,
    /// Tokens the conversation holds right after a relay (kept prefix and note).
    pub kept_tokens: u64,
    /// Context size at which native compaction would fire on its own.
    pub emergency_tokens: u64,
    /// Prompt-cache lifetime in ms when known (300000 or 3600000).
    #[serde(default)] pub ttl_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ForkPlan {
    pub relay_at_tokens: Option<u64>,
    pub due: bool,
    pub n: Option<u64>,
    pub basis: String,
    pub reason: String,
}

fn unknown(reason: &str) -> ForkPlan {
    ForkPlan { relay_at_tokens: None, due: false, n: None, basis: "unknown".into(), reason: reason.into() }
}

pub fn plan(i: &ForkInput) -> ForkPlan {
    let Some(rates) = reference_rates(Provider::Anthropic, &i.model, i.kept_tokens).filter(|r| r.valid() && r.read > 0.) else {
        return unknown("exact model pricing unavailable");
    };
    let Some(last) = i.requests.last() else { return unknown("no observed request yet") };
    let growth: Vec<f64> = i.requests.windows(2)
        .filter_map(|w| (w[1].context() > w[0].context()).then(|| (w[1].context() - w[0].context()) as f64))
        .collect();
    if growth.is_empty() { return unknown("own request growth unavailable"); }
    let g = growth.iter().sum::<f64>() / growth.len() as f64;
    let ctx: u64 = i.requests.iter().map(Request::context).sum();
    let hit = if ctx > 0 { i.requests.iter().map(|r| r.read).sum::<u64>() as f64 / ctx as f64 } else { 0. };
    let cold = i.ttl_ms.and_then(|t| rates.cold(Provider::Anthropic, t)).unwrap_or(rates.input);
    let carry = (hit * rates.read + (1. - hit) * cold).max(rates.read);
    // Forecast before a measured relay: the fork reads the whole context warm and
    // writes a short answer; the successor writes the kept prefix cold once.
    let now = last.context();
    let forecast = now as f64 * rates.read / 1e6 + 2_000. * rates.output / 1e6 + i.kept_tokens as f64 * cold / 1e6;
    let priced = i.restoration.as_ref().filter(|r| !r.is_empty()).map(|rows| rows.iter()
        .map(|r| (r.input as f64 * rates.input + r.read as f64 * rates.read + r.write as f64 * cold + r.output as f64 * rates.output) / 1e6)
        .sum::<f64>());
    let (k, basis) = match priced.or(i.restoration_usd).filter(|k| k.is_finite() && *k >= 0.) {
        Some(k) => (k, "own-session-fork-relay-measured"),
        None => (forecast, "own-session-fork-relay-forecast-not-measured"),
    };
    let nstar = (2. * k * 1e6 / (carry * g)).sqrt().max(1.);
    let cost = |n: f64| k / n + carry * g * (n + 1.) / 2e6;
    let (lo, hi) = (nstar.floor().max(1.), nstar.ceil().max(1.));
    let n = if cost(lo) <= cost(hi) { lo } else { hi };
    let economic = (i.kept_tokens as f64 + g * n).ceil() as u64;
    let feasible = i.emergency_tokens.saturating_sub(g.ceil() as u64).max(i.kept_tokens);
    let at = economic.min(feasible);
    ForkPlan {
        relay_at_tokens: Some(at), due: now >= at, n: Some(n as u64), basis: basis.into(),
        reason: format!("g={g:.0}; n={n}; k_usd={k:.4}; carry={carry:.4}; hit={hit:.3}; economic={economic}; last_feasible={feasible}; requests={}", i.requests.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rows(start: u64, step: u64, count: u64) -> Vec<Request> {
        (0..count).map(|k| { let c = start + step * k; Request { input: 100, read: c - 600, write: 500, output: 300 } }).collect()
    }
    fn input(requests: Vec<Request>) -> ForkInput {
        ForkInput { model: "claude-opus-5-5".into(), requests, restoration_usd: None, restoration: None, kept_tokens: 20_000, emergency_tokens: 257_000, ttl_ms: Some(300_000) }
    }
    #[test]
    fn eoq_matches_the_closed_form() {
        let p = plan(&input(rows(40_000, 2_000, 20)));
        // g = 2000; hit is close to 1 so carry is close to the read rate 0.2.
        // Worked by hand: hit 0.98983, carry 0.24881, K 0.1556 USD, n* 25.007, n 25.
        assert_eq!(p.n, Some(25));
        assert_eq!(p.relay_at_tokens, Some(70_000));
        assert!(p.due, "the last request held 78000 tokens");
        assert!(p.basis.ends_with("forecast-not-measured"));
    }
    #[test]
    fn measured_cost_moves_the_point_and_emergency_caps_it() {
        let mut i = input(rows(40_000, 2_000, 20));
        i.restoration_usd = Some(0.01);
        let cheap = plan(&i).relay_at_tokens.unwrap();
        i.restoration_usd = Some(5.0);
        let dear = plan(&i).relay_at_tokens.unwrap();
        assert!(cheap < dear, "{cheap} {dear}");
        assert_eq!(dear, 257_000 - 2_000, "capped one request before the native trigger");
    }
    #[test]
    fn measured_rows_are_priced_with_the_model_rates() {
        let mut i = input(rows(40_000, 2_000, 20));
        // fork: 78000 read warm, 1000 out; successor: 20000 written cold.
        i.restoration = Some(vec![Request { input: 0, read: 78_000, write: 0, output: 1_000 }, Request { input: 0, read: 0, write: 20_000, output: 0 }]);
        let p = plan(&i);
        assert!(p.basis.ends_with("measured"));
        assert!(p.reason.contains("k_usd=0.1356"), "{}", p.reason); // 0.0156 + 0.02 + 0.1
    }
    #[test]
    fn unknown_without_growth_or_price() {
        assert_eq!(plan(&input(rows(40_000, 0, 5))).basis, "unknown");
        let mut i = input(rows(40_000, 2_000, 5));
        i.model = "gpt-4".into();
        assert!(plan(&i).relay_at_tokens.is_none());
    }
}
