use super::policy::Grant;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

#[derive(Default)]
pub struct Flows(HashMap<(u8, u16, u16), Instant>);

impl Flows {
    pub fn allow(&mut self, g: &Grant, p: &[u8], out: bool, now: Instant) -> bool {
        if p.len() < 28 {
            return false;
        }
        let source = u16::from_be_bytes([p[20], p[21]]);
        let dest = u16::from_be_bytes([p[22], p[23]]);
        let (port, service) = if out { (source, dest) } else { (dest, source) };
        if port == 0 {
            return false;
        }
        let ports = match p[9] {
            6 if p.len() >= 40
                && (5..=((p.len() - 20) / 4)).contains(&usize::from(p[32] >> 4))
                && (out || p[33] & 0x12 != 2) =>
            {
                &g.tcp
            }
            17 if usize::from(u16::from_be_bytes([p[24], p[25]])) == p.len() - 20 => &g.udp,
            _ => return false,
        };
        if ports.binary_search(&service).is_err() {
            return false;
        }
        let key = (p[9], port, service);
        if !out {
            return self.0.get(&key).is_some_and(|until| now < *until);
        }
        if self.0.len() >= 4096 && !self.0.contains_key(&key) {
            self.0.retain(|_, until| *until > now);
            if self.0.len() >= 4096 {
                return false;
            }
        }
        self.0.insert(
            key,
            now + Duration::from_secs(if p[9] == 6 { 600 } else { 60 }),
        );
        true
    }
}

#[test]
fn only_expected_responses() {
    let g:Grant=serde_json::from_value(serde_json::json!({"department":"dev","device":"a","peer_sha256":"b","local":"10.0.0.1","remote":"10.0.0.2","endpoint":"192.0.2.1:443","tcp":[443],"udp":[53]})).unwrap();
    let mut f = Flows::default();
    let mut p = [0; 28];
    p[9] = 17;
    p[21] = 1;
    p[23] = 53;
    p[25] = 8;
    let t = Instant::now();
    let mut back = p;
    back.swap(21, 23);
    assert!(!f.allow(&g, &back, false, t));
    assert!(f.allow(&g, &p, true, t));
    assert!(f.allow(&g, &back, false, t));
    assert!(!f.allow(&g, &back, false, t + Duration::from_secs(60)));
    p[23] = 22;
    assert!(!f.allow(&g, &p, true, t));
    p[9] = 6;
    assert!(!f.allow(&g, &p, true, t));
    let mut tcp = [0; 40];
    tcp[9] = 6;
    tcp[21] = 8;
    tcp[22..24].copy_from_slice(&443u16.to_be_bytes());
    tcp[32] = 0x50;
    tcp[33] = 2;
    assert!(f.allow(&g, &tcp, true, t));
    tcp.swap(20, 22);
    tcp.swap(21, 23);
    assert!(!f.allow(&g, &tcp, false, t));
    tcp[33] = 0x12;
    assert!(f.allow(&g, &tcp, false, t));
}
