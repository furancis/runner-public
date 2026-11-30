//! Prompt-cache list prices per model, used by the relay timing formulas.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider { Anthropic, Openai }

/// Anthropic categories are disjoint; OpenAI input includes cached tokens.
/// Missing fields remain unknown, rather than silently becoming free tokens.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub uncached: Option<u64>, pub read: Option<u64>, pub write: Option<u64>,
    pub write_5m: Option<u64>, pub write_1h: Option<u64>, pub output: Option<u64>,
}
impl Usage {
    pub fn context(&self) -> Option<u64> { Some(self.uncached?.saturating_add(self.read?).saturating_add(self.write?)) }
    pub fn cost(&self, rates: Rates, ttl_ms: u64, provider:Provider) -> Option<f64> {
        let (input, read, write, output) = (self.uncached?, self.read?, self.write?, self.output?);
        let (w5, w1) = (self.write_5m.unwrap_or(0), self.write_1h.unwrap_or(0));
        if w5.checked_add(w1)? > write { return None; }
        let unknown = write - w5 - w1;
        let other_write_cost=if unknown==0 {0.}else{unknown as f64 * rates.cold(provider,ttl_ms)?};
        Some((input as f64 * rates.input + read as f64 * rates.read + w5 as f64 * rates.write_5m
            + w1 as f64 * rates.write_1h + other_write_cost
            + output as f64 * rates.output) / 1_000_000.)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Rates {
    pub input: f64, pub read: f64, pub write_5m: f64, pub write_1h: f64, pub output: f64,
    #[serde(default)] pub write_30m:Option<f64>, #[serde(default)] pub write_12h:Option<f64>,
}
impl Rates {
    pub fn valid(self) -> bool { [self.input,self.read,self.write_5m,self.write_1h,self.output].iter().chain(self.write_30m.iter()).chain(self.write_12h.iter()).all(|v| v.is_finite() && *v>=0.) && self.input>self.read }
    pub fn cold(self,provider:Provider,ttl:u64)->Option<f64> {
        match(provider,ttl){
            (Provider::Anthropic,300_000)=>Some(self.write_5m),
            (Provider::Anthropic,3_600_000)=>Some(self.write_1h),
            (Provider::Openai,1_800_000)=>self.write_30m,
            (Provider::Openai,43_200_000)=>self.write_12h,
            _=>None,
        }
    }
}
/// Snapshot from the recovered Windows rate owner, checked against the primary
/// provider sources recorded in work/reports/prior-art.md (2026-11-07).
/// Unknown models intentionally have no rate. All dollars are API-list-price
/// counterfactuals, never subscription billing/quota measurements.
pub fn reference_rates(provider: Provider, model: &str, context: u64) -> Option<Rates> {
    let model = model.to_ascii_lowercase().replace('.', "-");
    let tail=model.rsplit('/').next()?;
    let m = tail.strip_prefix("claude-").unwrap_or(tail);
    if provider==Provider::Openai && m=="gpt-6-1-sol" {
        // Primary model/pricing docs verified2026-11-07. These are Standard
        // API-equivalent estimates, not a subscription quota conversion.
        let multiplier=if context>272_000{2.}else{1.};
        return Some(Rates{input:2.*multiplier,read:0.1*multiplier,write_5m:0.,write_1h:0.,output:if context>272_000{15.}else{10.},write_30m:Some(2.5*multiplier),write_12h:Some(5.*multiplier)});
    }
    if provider==Provider::Openai && m=="gpt-6-1-terra" {
        let multiplier=if context>272_000{2.}else{1.};
        return Some(Rates{input:1.*multiplier,read:0.05*multiplier,write_5m:0.,write_1h:0.,output:if context>272_000{7.5}else{5.},write_30m:Some(1.25*multiplier),write_12h:Some(2.5*multiplier)});
    }
    let (input,read,output) = match provider {
        Provider::Anthropic if m.starts_with("fable-5-1") || m.starts_with("mythos-5-1") => (10.,0.25,50.),
        Provider::Anthropic if m.starts_with("opus-5-5") => (4.,0.2,20.),
        Provider::Anthropic if m.starts_with("sonnet-5-5") => (2.,0.1,10.),
        Provider::Anthropic if m.starts_with("haiku-5-5") => if context>100_000 {(0.5,0.05,2.5)} else {(0.1,0.01,0.5)},
        Provider::Anthropic if m.starts_with("fable-5") || m.starts_with("mythos-5") => (10.,1.,50.),
        // Other OpenAI models still need an exact verified rate observation.
        _ => return None,
    };
    Some(Rates {input,read,output,write_5m:input*1.25,write_1h:input*2.,write_30m:None,write_12h:None})
}
