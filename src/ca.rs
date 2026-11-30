//! CA database access (ICertView2 over DCOM) plus small parsing helpers.
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Issued,
    Failed,
}

/// One table row. Column layout depends on the tab (see `HEADERS` in main.rs).
/// d3/d4 hold OLE dates (days since 1899-12-30) for sorting/filtering.
#[derive(Default)]
pub struct Row {
    pub id: i64,
    pub c: [String; 8],
    pub d3: f64,
    pub d4: f64,
}

pub fn parse_date(s: &str) -> Option<f64> {
    let mut p = s.trim().split('-');
    let y: i64 = p.next()?.parse().ok()?;
    let m: i64 = p.next()?.parse().ok()?;
    let d: i64 = p.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146097 + doe - 719468 + 25569) as f64)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn ole_str(d: f64) -> String {
    if d <= 0.0 {
        return String::new();
    }
    let days = d.floor();
    let secs = ((d - days) * 86400.0).round() as i64;
    let z = days as i64 - 25569 + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (m <= 2) as i64;
    format!("{y:04}-{m:02}-{day:02} {:02}:{:02}", secs / 3600, secs % 3600 / 60)
}

// ---- SAN extension parsing (DER GeneralNames) ----

#[cfg_attr(not(windows), allow(dead_code))]
fn b64(s: &str) -> Vec<u8> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for ch in s.bytes() {
        let v = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        } as u32;
        acc = acc << 6 | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let t = *b.first()?;
    let l = *b.get(1)? as usize;
    let (len, off) = if l < 0x80 {
        (l, 2)
    } else {
        let n = l & 0x7f;
        if n == 0 || n > 3 {
            return None;
        }
        let mut v = 0usize;
        for i in 0..n {
            v = v << 8 | *b.get(2 + i)? as usize;
        }
        (v, 2 + n)
    };
    Some((t, b.get(off..off + len)?, &b[off + len..]))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn parse_san(der: &[u8]) -> String {
    let Some((0x30, mut rest, _)) = tlv(der) else { return String::new() };
    let mut out = Vec::new();
    while let Some((tag, c, next)) = tlv(rest) {
        rest = next;
        let txt = || String::from_utf8_lossy(c).into_owned();
        match tag {
            0x82 => out.push(format!("DNS:{}", txt())),
            0x81 => out.push(format!("Email:{}", txt())),
            0x86 => out.push(format!("URI:{}", txt())),
            0x87 if c.len() == 4 => out.push(format!("IP:{}.{}.{}.{}", c[0], c[1], c[2], c[3])),
            0x87 if c.len() == 16 => {
                let g: Vec<String> = c.chunks(2).map(|p| format!("{:x}", (p[0] as u16) << 8 | p[1] as u16)).collect();
                out.push(format!("IP:{}", g.join(":")));
            }
            0xa0 => {
                // otherName: OID, [0] { UTF8String } (e.g. UPN)
                if let Some((_, _, r)) = tlv(c) {
                    if let Some((_, inner, _)) = tlv(r) {
                        if let Some((_, s, _)) = tlv(inner) {
                            out.push(format!("Other:{}", String::from_utf8_lossy(s)));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out.join(", ")
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::mem::{zeroed, ManuallyDrop};
    use windows::core::{BSTR, GUID};
    use windows::Win32::Security::Cryptography::Certificates::*;
    use windows::Win32::System::Com::*;
    use windows::Win32::System::Variant::*;

    // CLSID of CertView (certview.h)
    const CLSID_CERTVIEW: GUID = GUID::from_u128(0xa12d0f7a_1e84_11d1_9bd6_00c04fb683fa);
    const SEEK_EQ: i32 = 1;
    const SEEK_LE: i32 = 4;
    const SEEK_GE: i32 = 8;
    const SORT_DESC: i32 = 2;

    #[derive(Clone, Copy)]
    enum Ty {
        Int,
        Date,
        Str,
        Hres,
        Disp,
    }

    enum Val {
        N,
        I(i32),
        F(f64),
        S(String),
    }

    struct Com;
    impl Drop for Com {
        fn drop(&mut self) {
            unsafe { CoUninitialize() }
        }
    }

    fn es(e: windows::core::Error) -> String {
        e.to_string()
    }

    fn vi(x: i32) -> VARIANT {
        unsafe {
            let mut v: VARIANT = zeroed();
            (*v.Anonymous.Anonymous).vt = VT_I4;
            (*v.Anonymous.Anonymous).Anonymous.lVal = x;
            v
        }
    }

    fn vs(s: &str) -> VARIANT {
        unsafe {
            let mut v: VARIANT = zeroed();
            (*v.Anonymous.Anonymous).vt = VT_BSTR;
            (*v.Anonymous.Anonymous).Anonymous.bstrVal = ManuallyDrop::new(BSTR::from(s)); // freed at process end
            v
        }
    }

    fn val(cv: &IEnumCERTVIEWCOLUMN, flags: i32) -> Val {
        unsafe {
            let mut v: VARIANT = zeroed();
            if cv.GetValue(ENUM_CERT_COLUMN_VALUE_FLAGS(flags), &mut v).is_err() {
                return Val::N;
            }
            let a = &v.Anonymous.Anonymous;
            let r = if a.vt == VT_I4 || a.vt == VT_UI4 {
                Val::I(a.Anonymous.lVal)
            } else if a.vt == VT_I2 {
                Val::I(a.Anonymous.iVal as i32)
            } else if a.vt == VT_DATE {
                Val::F(a.Anonymous.date)
            } else if a.vt == VT_R8 {
                Val::F(a.Anonymous.dblVal)
            } else if a.vt == VT_BSTR {
                Val::S((*a.Anonymous.bstrVal).to_string())
            } else {
                Val::N
            };
            let _ = VariantClear(&mut v);
            r
        }
    }

    fn next_row(r: &IEnumCERTVIEWROW) -> Result<i32, String> {
        let mut i = -1;
        unsafe { r.Next(&mut i).map_err(es)? };
        Ok(i)
    }

    fn next_col(c: &IEnumCERTVIEWCOLUMN) -> Result<i32, String> {
        let mut i = -1;
        unsafe { c.Next(&mut i).map_err(es)? };
        Ok(i)
    }

    fn open(server: &str) -> Result<(Com, ICertView2), String> {
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().map_err(es)?;
            let com = Com;
            let v: ICertView2 = CoCreateInstance(&CLSID_CERTVIEW, None, CLSCTX_INPROC_SERVER).map_err(es)?;
            v.OpenConnection(&BSTR::from(server)).map_err(|e| format!("Cannot connect to '{server}': {e}"))?;
            Ok((com, v))
        }
    }

    fn idx(v: &ICertView2, names: &[&str]) -> Option<i32> {
        names.iter().find_map(|n| unsafe {
            let mut i = 0;
            v.GetColumnIndex(CVRC_COLUMN(0), &BSTR::from(*n), &mut i).ok().map(|_| i)
        })
    }

    fn restrict(v: &ICertView2, col: i32, op: i32, sort: i32, val: VARIANT) -> Result<(), String> {
        unsafe { v.SetRestriction(CERT_VIEW_COLUMN_INDEX(col), CERT_VIEW_SEEK_OPERATOR_FLAGS(op), sort, &val).map_err(es) }
    }

    pub fn load(server: &str, kind: Kind, mut sink: impl FnMut(Vec<Row>)) -> Result<(), String> {
        let (_com, v) = open(server)?;
        let spec: [(&[&str], Ty); 8] = match kind {
            Kind::Issued => [
                (&["RequestID"], Ty::Int),
                (&["Request.RequesterName"], Ty::Str),
                (&["CertificateTemplate"], Ty::Str),
                (&["NotBefore"], Ty::Date),
                (&["NotAfter"], Ty::Date),
                (&["CommonName"], Ty::Str),
                (&["CertificateHash"], Ty::Str),
                (&[], Ty::Str),
            ],
            Kind::Failed => [
                (&["RequestID"], Ty::Int),
                (&["Request.RequesterName"], Ty::Str),
                (&["CertificateTemplate"], Ty::Str),
                (&["Request.SubmittedWhen"], Ty::Date),
                (&["Request.DispositionMessage"], Ty::Str),
                (&["Request.CommonName"], Ty::Str),
                (&["Request.StatusCode"], Ty::Hres),
                (&["Request.Disposition"], Ty::Disp),
            ],
        };
        let cols: Vec<(i32, usize, Ty)> =
            spec.iter().enumerate().filter_map(|(slot, (n, ty))| idx(&v, n).map(|i| (i, slot, *ty))).collect();
        unsafe {
            v.SetResultColumnCount(cols.len() as i32).map_err(es)?;
            for (i, _, _) in &cols {
                v.SetResultColumn(*i).map_err(es)?;
            }
        }
        let rid = idx(&v, &["RequestID"]).ok_or("RequestID column not found")?;
        let disp = idx(&v, &["Request.Disposition", "Disposition"]).ok_or("Disposition column not found")?;
        match kind {
            // 20 = issued; 30 = failed, 31 = denied
            Kind::Issued => restrict(&v, disp, SEEK_EQ, 0, vi(20))?,
            Kind::Failed => {
                restrict(&v, disp, SEEK_GE, 0, vi(30))?;
                restrict(&v, disp, SEEK_LE, 0, vi(31))?;
            }
        }
        restrict(&v, rid, 0, SORT_DESC, unsafe { zeroed() })?;

        let rows = unsafe { v.OpenView().map_err(es)? };
        let mut batch = Vec::with_capacity(2000);
        while next_row(&rows)? >= 0 {
            let cv = unsafe { rows.EnumCertViewColumn().map_err(es)? };
            let mut r = Row::default();
            for (_, slot, ty) in &cols {
                if next_col(&cv)? < 0 {
                    break;
                }
                let x = val(&cv, 0);
                let s = match (ty, x) {
                    (Ty::Int, Val::I(i)) => i.to_string(),
                    (Ty::Hres, Val::I(i)) => format!("0x{:08x}", i as u32),
                    (Ty::Disp, Val::I(30)) => "Failed".into(),
                    (Ty::Disp, Val::I(31)) => "Denied".into(),
                    (Ty::Disp, Val::I(i)) => i.to_string(),
                    (Ty::Date, Val::F(d)) => {
                        if *slot == 3 {
                            r.d3 = d;
                        } else {
                            r.d4 = d;
                        }
                        ole_str(d)
                    }
                    (Ty::Str, Val::S(s)) if *slot == 6 && kind == Kind::Issued => s.split_whitespace().collect(),
                    (Ty::Str, Val::S(s)) => s,
                    _ => String::new(),
                };
                r.c[*slot] = s;
            }
            r.id = r.c[0].parse().unwrap_or(0);
            batch.push(r);
            if batch.len() >= 2000 {
                sink(std::mem::replace(&mut batch, Vec::with_capacity(2000)));
            }
        }
        if !batch.is_empty() {
            sink(batch);
        }
        Ok(())
    }

    /// Scans the extension table for SAN extensions (OID 2.5.29.17). Slow on big CAs.
    pub fn load_sans(server: &str) -> Result<HashMap<i64, String>, String> {
        let (_com, v) = open(server)?;
        unsafe { v.SetTable(CVRC_TABLE(0x30000)).map_err(es)? }; // CVRC_TABLE_EXTENSIONS
        let id = idx(&v, &["ExtensionRequestId", "ExtensionRequestID", "RequestID"]).ok_or("Extension request id column not found")?;
        let name = idx(&v, &["ExtensionName"]).ok_or("ExtensionName column not found")?;
        let raw = idx(&v, &["ExtensionRawValue"]).ok_or("ExtensionRawValue column not found")?;
        unsafe {
            v.SetResultColumnCount(2).map_err(es)?;
            v.SetResultColumn(id).map_err(es)?;
            v.SetResultColumn(raw).map_err(es)?;
        }
        restrict(&v, name, SEEK_EQ, 0, vs("2.5.29.17"))?;
        let rows = unsafe { v.OpenView().map_err(es)? };
        let mut map = HashMap::new();
        while next_row(&rows)? >= 0 {
            let cv = unsafe { rows.EnumCertViewColumn().map_err(es)? };
            next_col(&cv)?;
            let Val::I(rid) = val(&cv, 0) else { continue };
            next_col(&cv)?;
            // 1 = CV_OUT_BASE64 (no header)
            if let Val::S(b) = val(&cv, 1) {
                map.insert(rid as i64, parse_san(&b64(&b)));
            }
        }
        Ok(map)
    }
}

#[cfg(windows)]
pub use imp::{load, load_sans};

#[cfg(not(windows))]
pub fn load(_: &str, _: Kind, _: impl FnMut(Vec<Row>)) -> Result<(), String> {
    Err("Windows only".into())
}
#[cfg(not(windows))]
pub fn load_sans(_: &str) -> Result<HashMap<i64, String>, String> {
    Err("Windows only".into())
}
