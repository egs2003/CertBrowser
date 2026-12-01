//! CA database access (ICertView2 over DCOM) plus small parsing helpers.
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Issued,
    Revoked,
}

/// One table row. Column layout depends on the tab (see `HEADERS` in main.rs).
/// d3/d4 hold OLE dates (days since 1899-12-30) for sorting/filtering.
#[derive(Default)]
pub struct Row {
    pub id: i64,
    pub c: [String; 9],
    pub d3: f64,
    pub d4: f64,
    pub san: bool, // SAN (c[7]) already known from the certificate
}

pub fn parse_date(s: &str) -> Option<f64> {
    let s = s.trim();
    let mut p: Vec<&str> = s.split(['-', '.', '/']).collect();
    if s.contains('.') {
        p.reverse(); // DD.MM.YYYY
    }
    let mut p = p.into_iter();
    let y: i64 = p.next()?.trim().parse().ok()?;
    let m: i64 = p.next()?.trim().parse().ok()?;
    let d: i64 = p.next()?.trim().parse().ok()?;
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
fn first_name(san: &str) -> String {
    let mut it = san.split(", ");
    let first = it.next().unwrap_or("");
    let dns = san.split(", ").find_map(|x| x.strip_prefix("DNS:"));
    dns.unwrap_or(first).to_string()
}

#[cfg_attr(not(windows), allow(dead_code))]
fn san_from_cert(der: &[u8]) -> String {
    (|| {
        let (_, c, _) = tlv(der)?;
        let (_, mut r, _) = tlv(c)?;
        while let Some((t, body, next)) = tlv(r) {
            r = next;
            if t != 0xa3 {
                continue;
            }
            let (_, mut exts, _) = tlv(body)?;
            while let Some((_, e, n)) = tlv(exts) {
                exts = n;
                let (t1, oid, rest) = tlv(e)?;
                if t1 == 0x06 && oid == [0x55, 0x1d, 0x11] {
                    let (t2, v2, after) = tlv(rest)?;
                    let oct = if t2 == 0x01 { tlv(after)?.1 } else { v2 };
                    return Some(parse_san(oct));
                }
            }
        }
        None
    })()
    .unwrap_or_default()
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
    use windows::Win32::Security::Cryptography::{CryptFindOIDInfo, CRYPT_OID_INFO_OID_KEY, CRYPT_TEMPLATE_OID_GROUP_ID};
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
        Reason,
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

    fn reason(i: i32) -> String {
        match i {
            0 => "Unspecified",
            1 => "Key compromise",
            2 => "CA compromise",
            3 => "Affiliation changed",
            4 => "Superseded",
            5 => "Cessation of operation",
            6 => "Certificate hold",
            8 => "Remove from CRL",
            9 => "Privilege withdrawn",
            10 => "AA compromise",
            _ => return i.to_string(),
        }
        .into()
    }

    fn com_init() -> Result<Com, String> {
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok().map_err(es)? };
        Ok(Com)
    }

    /// Resolves a template OID to "Name (OID)" via CryptoAPI (looks into AD); cached.
    fn template_name(oid: &str, cache: &mut HashMap<String, String>) -> String {
        if oid.is_empty() || !oid.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            return oid.to_string();
        }
        cache
            .entry(oid.to_string())
            .or_insert_with(|| unsafe {
                let k = std::ffi::CString::new(oid).unwrap();
                let p = CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, k.as_ptr() as *const _, CRYPT_TEMPLATE_OID_GROUP_ID);
                if p.is_null() {
                    return oid.to_string();
                }
                match (*p).pwszName.to_string() {
                    Ok(n) if !n.is_empty() => n,
                    _ => oid.to_string(),
                }
            })
            .clone()
    }

    /// Lists CAs registered in AD (ICertConfig), as "server\\CA name".
    pub fn list_cas() -> Result<Vec<String>, String> {
        let _com = com_init()?;
        unsafe {
            let c: ICertConfig = CoCreateInstance(&CCertConfig, None, CLSCTX_INPROC_SERVER).map_err(es)?;
            let n = c.Reset(0).map_err(es)?;
            let mut out = Vec::new();
            for _ in 0..n {
                if c.Next().map_err(es)? < 0 {
                    break;
                }
                out.push(c.GetField(&BSTR::from("Config")).map_err(es)?.to_string());
            }
            Ok(out)
        }
    }

    pub fn load(server: &str, kind: Kind, limit: usize, mut sink: impl FnMut(Vec<Row>)) -> Result<(), String> {
        let (_com, v) = open(server)?;
        // slots 0..9 are the visible columns; 9.. are hidden helpers for "Issued To"
        let spec: [(&[&str], Ty); 14] = match kind {
            Kind::Issued => [
                (&["RequestID"], Ty::Int),
                (&["Request.RequesterName"], Ty::Str),
                (&["CertificateTemplate"], Ty::Str),
                (&["NotBefore"], Ty::Date),
                (&["NotAfter"], Ty::Date),
                (&[], Ty::Str), // Issued To (derived)
                (&["CertificateHash"], Ty::Str),
                (&[], Ty::Str), // SANs (filled on demand)
                (&[], Ty::Str),
                (&["CommonName"], Ty::Str),
                (&["DistinguishedName"], Ty::Str),
                (&["OrgUnit"], Ty::Str),
                (&["Organization"], Ty::Str),
                (&["RawCertificate"], Ty::Str), // read lazily, only for rows without any subject name
            ],
            Kind::Revoked => [
                (&["RequestID"], Ty::Int),
                (&["Request.RequesterName"], Ty::Str),
                (&["CertificateTemplate"], Ty::Str),
                (&["NotBefore"], Ty::Date),
                (&["NotAfter"], Ty::Date),
                (&[], Ty::Str),
                (&["CertificateHash"], Ty::Str),
                (&["Request.RevokedWhen"], Ty::Date),
                (&["Request.RevokedReason"], Ty::Reason),
                (&["CommonName"], Ty::Str),
                (&["DistinguishedName"], Ty::Str),
                (&["OrgUnit"], Ty::Str),
                (&["Organization"], Ty::Str),
                (&["RawCertificate"], Ty::Str),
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
            Kind::Revoked => restrict(&v, disp, SEEK_EQ, 0, vi(21))?, // 21 = revoked
        }
        restrict(&v, rid, 0, SORT_DESC, unsafe { zeroed() })?;

        let rows = unsafe { v.OpenView().map_err(es)? };
        let mut batch = Vec::with_capacity(2000);
        let mut tcache = HashMap::new();
        let mut total = 0usize;
        while next_row(&rows)? >= 0 {
            let cv = unsafe { rows.EnumCertViewColumn().map_err(es)? };
            let mut r = Row::default();
            let mut t: [String; 14] = Default::default();
            for (_, slot, ty) in &cols {
                if *slot >= 10 {
                    continue; // lazy helper columns, read below only when needed
                }
                if next_col(&cv)? < 0 {
                    break;
                }
                let x = val(&cv, 0);
                let mut s = match (ty, x) {
                    (Ty::Int, Val::I(i)) => i.to_string(),
                    (Ty::Reason, Val::I(i)) => reason(i),
                    (Ty::Date, Val::F(d)) => {
                        match slot {
                            3 => r.d3 = d,
                            4 => r.d4 = d,
                            _ => {}
                        }
                        ole_str(d)
                    }
                    (Ty::Str, Val::S(s)) if *slot == 6 => s.split_whitespace().collect(),
                    (Ty::Str, Val::S(s)) => s,
                    _ => String::new(),
                };
                if *slot == 2 {
                    s = template_name(&s, &mut tcache);
                }
                t[*slot] = s;
            }
            // "Issued To" like the Windows certificate dialog: CN, else OU, else O, else DN, else
            // (empty subject, e.g. domain controllers) the SAN DNS name. Only rows without a CN
            // pay for the extra round trips.
            let mut issued_to = std::mem::take(&mut t[9]);
            if issued_to.is_empty() {
                for (_, slot, _) in cols.iter().filter(|c| (10..13).contains(&c.1)) {
                    if next_col(&cv)? < 0 {
                        break;
                    }
                    if let Val::S(x) = val(&cv, 0) {
                        t[*slot] = x;
                    }
                }
                issued_to = [11, 12, 10].iter().map(|&i| t[i].clone()).find(|x| !x.is_empty()).unwrap_or_default();
                if issued_to.is_empty() && cols.iter().any(|c| c.1 == 13) && next_col(&cv)? >= 0 {
                    if let Val::S(b) = val(&cv, 1) {
                        let san = san_from_cert(&b64(&b));
                        if !san.is_empty() {
                            issued_to = first_name(&san);
                            if kind == Kind::Issued {
                                t[7] = san;
                                r.san = true;
                            }
                        }
                    }
                }
            }
            for i in 0..9 {
                r.c[i] = std::mem::take(&mut t[i]);
            }
            r.c[5] = issued_to;
            r.id = r.c[0].parse().unwrap_or(0);
            batch.push(r);
            if batch.len() >= 2000 {
                sink(std::mem::replace(&mut batch, Vec::with_capacity(2000)));
            }
            total += 1;
            if limit > 0 && total >= limit {
                break; // newest first, so this keeps the newest `limit` rows
            }
        }
        if !batch.is_empty() {
            sink(batch);
        }
        Ok(())
    }

    /// SANs of the wanted certificates (`ids`) inside the given RequestID ranges, newest range first.
    pub fn load_sans(server: &str, ranges: &[(i32, i32)], ids: &std::collections::HashSet<i64>, mut progress: impl FnMut(usize)) -> Result<HashMap<i64, String>, String> {
        let _com = com_init()?;
        let mut map = HashMap::new();
        for &(lo, hi) in ranges {
            scan(server, lo, hi, ids, &mut map, &mut progress)?;
        }
        Ok(map)
    }

    fn scan(server: &str, lo: i32, hi: i32, ids: &std::collections::HashSet<i64>, map: &mut HashMap<i64, String>, progress: &mut impl FnMut(usize)) -> Result<(), String> {
        let (_com, v) = open(server)?;
        let id = idx(&v, &["RequestID"]).ok_or("RequestID column not found")?;
        let raw = idx(&v, &["RawCertificate"]).ok_or("RawCertificate column not found")?;
        let disp = idx(&v, &["Request.Disposition", "Disposition"]).ok_or("Disposition column not found")?;
        unsafe {
            v.SetResultColumnCount(2).map_err(es)?;
            v.SetResultColumn(id).map_err(es)?;
            v.SetResultColumn(raw).map_err(es)?;
        }
        let r = |e: String| format!("restriction: {e}");
        restrict(&v, disp, SEEK_EQ, 0, vi(20)).map_err(r)?;
        restrict(&v, id, SEEK_GE, SORT_DESC, vi(lo)).map_err(r)?; // newest first
        restrict(&v, id, SEEK_LE, 0, vi(hi)).map_err(r)?;
        let rows = unsafe { v.OpenView().map_err(|e| format!("open view: {}", es(e)))? };
        let mut n = 0usize;
        while next_row(&rows)? >= 0 {
            let cv = unsafe { rows.EnumCertViewColumn().map_err(es)? };
            next_col(&cv)?;
            let Val::I(rid) = val(&cv, 0) else { continue };
            // the (large) raw certificate is only transferred for wanted rows
            if !ids.contains(&(rid as i64)) {
                continue;
            }
            next_col(&cv)?;
            if let Val::S(b) = val(&cv, 1) {
                map.insert(rid as i64, san_from_cert(&b64(&b)));
            }
            n += 1;
            if n % 25 == 0 {
                progress(25);
            }
        }
        progress(n % 25);
        Ok(())
    }

    fn serial_of(server: &str, id: i64) -> Result<String, String> {
        let (_c, v) = open(server)?;
        let rid = idx(&v, &["RequestID"]).ok_or("RequestID column not found")?;
        let sn = idx(&v, &["SerialNumber"]).ok_or("SerialNumber column not found")?;
        unsafe {
            v.SetResultColumnCount(1).map_err(es)?;
            v.SetResultColumn(sn).map_err(es)?;
        }
        restrict(&v, rid, SEEK_EQ, 0, vi(id as i32))?;
        let rows = unsafe { v.OpenView().map_err(es)? };
        if next_row(&rows)? < 0 {
            return Err("Certificate not found".into());
        }
        let cv = unsafe { rows.EnumCertViewColumn().map_err(es)? };
        next_col(&cv)?;
        match val(&cv, 0) {
            Val::S(x) => Ok(x.split_whitespace().collect()),
            _ => Err("Serial number not available".into()),
        }
    }

    /// Revokes the certificate of request `id` now. `reason`: 0..=6 (CRL reason code).
    pub fn revoke(server: &str, id: i64, reason: i32) -> Result<(), String> {
        let _com = com_init()?;
        let serial = serial_of(server, id)?;
        unsafe {
            let a: ICertAdmin2 = CoCreateInstance(&CCertAdmin, None, CLSCTX_INPROC_SERVER).map_err(es)?;
            a.RevokeCertificate(&BSTR::from(server), &BSTR::from(serial.as_str()), reason, 0.0).map_err(es)
        }
    }

    /// Raw DER of one certificate.
    pub fn fetch_cert(server: &str, id: i64) -> Result<Vec<u8>, String> {
        let _com = com_init()?;
        let (_c2, v) = open(server)?;
        let rid = idx(&v, &["RequestID"]).ok_or("RequestID column not found")?;
        let raw = idx(&v, &["RawCertificate"]).ok_or("RawCertificate column not found")?;
        unsafe {
            v.SetResultColumnCount(1).map_err(es)?;
            v.SetResultColumn(raw).map_err(es)?;
        }
        restrict(&v, rid, SEEK_EQ, 0, vi(id as i32))?;
        let rows = unsafe { v.OpenView().map_err(es)? };
        if next_row(&rows)? < 0 {
            return Err("Certificate not found".into());
        }
        let cv = unsafe { rows.EnumCertViewColumn().map_err(es)? };
        next_col(&cv)?;
        match val(&cv, 1) {
            Val::S(b) => Ok(b64(&b)),
            _ => Err("Certificate has no data".into()),
        }
    }
}

#[cfg(windows)]
pub use imp::{fetch_cert, list_cas, load, load_sans, revoke};

#[cfg(not(windows))]
pub fn load(_: &str, _: Kind, _: usize, _: impl FnMut(Vec<Row>)) -> Result<(), String> {
    Err("Windows only".into())
}
#[cfg(not(windows))]
pub fn list_cas() -> Result<Vec<String>, String> {
    Err("Windows only".into())
}
#[cfg(not(windows))]
pub fn load_sans(_: &str, _: &[(i32, i32)], _: &std::collections::HashSet<i64>, _: impl FnMut(usize)) -> Result<HashMap<i64, String>, String> {
    Err("Windows only".into())
}
#[cfg(not(windows))]
pub fn revoke(_: &str, _: i64, _: i32) -> Result<(), String> {
    Err("Windows only".into())
}
#[cfg(not(windows))]
pub fn fetch_cert(_: &str, _: i64) -> Result<Vec<u8>, String> {
    Err("Windows only".into())
}
