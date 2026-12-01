#![cfg_attr(all(not(debug_assertions), windows), windows_subsystem = "windows")]
mod ca;

use ca::{Kind, Row};
use slint::{Model, ModelNotify, ModelRc, ModelTracker, SharedString, Timer, TimerMode, VecModel};
use std::{
    cell::RefCell,
    cmp::Ordering,
    collections::{HashMap, HashSet},
    rc::Rc,
    sync::mpsc,
    time::{Duration, Instant},
};

slint::include_modules!();

const NC: usize = 9;
const HEADERS: [&[&str]; 2] = [
    &["Request ID", "Requester", "Template", "Valid from", "Valid until", "Issued To", "Hash", "SANs"],
    &["Request ID", "Requester", "Template", "Valid from", "Valid until", "Issued To", "Hash", "Revoked on", "Reason"],
];

#[derive(Default)]
struct Store {
    rows: Vec<Row>,
    view: Vec<usize>,
    loading: bool,
}

/// Per-column filter: text (contains any / contains none) and exact-value selection.
#[derive(Clone, Default)]
struct ColFilter {
    inc: Vec<String>,
    exc: Vec<String>,
    inc_raw: String,
    exc_raw: String,
    vals: HashSet<String>,
    val_exclude: bool,
}

impl ColFilter {
    fn active(&self) -> bool {
        !self.inc.is_empty() || !self.exc.is_empty() || !self.vals.is_empty()
    }
    fn ok(&self, c: &str) -> bool {
        (self.inc.is_empty() || self.inc.iter().any(|t| has(c, t)))
            && !self.exc.iter().any(|t| has(c, t))
            && (self.vals.is_empty() || self.vals.contains(&c.to_lowercase()) != self.val_exclude)
    }
}

#[derive(Clone, Default)]
struct Filter {
    gen: Vec<String>,
    ef: Option<f64>,
    xt: Option<f64>,
}

struct Fp {
    col: usize,
    shown: Vec<String>, // lowercase keys of the listed values
}

#[derive(Default)]
struct State {
    tab: usize,
    stores: [Store; 2],
    sort: (usize, bool), // (column, ascending); default Request ID descending
    filter: Filter,
    colf: [[ColFilter; NC]; 2],
    fp: Option<Fp>,
    server: String,
    msg: String,
    cas: Vec<String>,
    started: Option<Instant>,
    progress: f32,
    sans_loading: bool,
    sans_pending: usize,
    sans_done: usize,
    sans_total: usize,
    san_map: HashMap<i64, String>,
    san_loaded: HashSet<i64>,
    load_limit: usize,
    rv_pending: Option<i64>,
    dirty: bool,
    last_refresh: Option<Instant>,
    san_err: Option<String>,
}

enum Msg {
    Batch(usize, Vec<Row>),
    Done(usize, Result<(), String>),
    SanProgress(usize),
    SanPart(Result<HashMap<i64, String>, String>),
    Cas(Result<Vec<String>, String>),
    Info(String),
    Revoked(i64, Result<(), String>),
}

struct RowsModel {
    st: Rc<RefCell<State>>,
    n: ModelNotify,
}

impl Model for RowsModel {
    type Data = RowData;
    fn row_count(&self) -> usize {
        let s = self.st.borrow();
        s.stores[s.tab].view.len()
    }
    fn row_data(&self, i: usize) -> Option<RowData> {
        let s = self.st.borrow();
        let st = &s.stores[s.tab];
        let r = &st.rows[*st.view.get(i)?];
        let g = |k: usize| SharedString::from(r.c[k].as_str());
        Some(RowData { c0: g(0), c1: g(1), c2: g(2), c3: g(3), c4: g(4), c5: g(5), c6: g(6), c7: g(7), c8: g(8) })
    }
    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.n
    }
}

fn has(h: &str, n: &str) -> bool {
    n.is_empty()
        || if h.is_ascii() {
            h.len() >= n.len() && h.as_bytes().windows(n.len()).any(|w| w.eq_ignore_ascii_case(n.as_bytes()))
        } else {
            h.to_lowercase().contains(n)
        }
}

fn matches(r: &Row, f: &Filter, cf: &[ColFilter; NC]) -> bool {
    f.ef.map_or(true, |v| r.d3 >= v) && f.xt.map_or(true, |v| r.d4 < v)
        && f.gen.iter().all(|t| r.c.iter().any(|c| has(c, t)))
        && cf.iter().enumerate().all(|(i, c)| !c.active() || c.ok(&r.c[i]))
}

fn ci(a: &str, b: &str) -> Ordering {
    a.bytes().map(|x| x.to_ascii_lowercase()).cmp(b.bytes().map(|x| x.to_ascii_lowercase()))
}

fn refresh(s: &mut State) {
    let (f, tab, (col, asc)) = (s.filter.clone(), s.tab, s.sort);
    let cf = s.colf[tab].clone();
    let st = &mut s.stores[tab];
    let rows = &st.rows;
    let mut view: Vec<usize> = (0..rows.len()).filter(|&i| matches(&rows[i], &f, &cf)).collect();
    view.sort_by(|&a, &b| {
        let (a, b) = (&rows[a], &rows[b]);
        let o = match col {
            0 => a.id.cmp(&b.id),
            3 => a.d3.total_cmp(&b.d3),
            4 => a.d4.total_cmp(&b.d4),
            _ => ci(&a.c[col], &b.c[col]),
        };
        if asc { o } else { o.reverse() }
    });
    st.view = view;
}

fn dur(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 60 { format!("{}m {:02}s", s / 60, s % 60) } else { format!("{s}s") }
}

fn sync(ui: &MainWindow, s: &State) {
    let st = &s.stores[s.tab];
    let loading = s.stores.iter().any(|x| x.loading);
    ui.set_busy(loading || s.sans_loading);
    ui.set_indeterminate(loading);
    ui.set_progress(if s.sans_loading { s.progress } else { -1.0 });
    ui.set_tab(s.tab as i32);
    ui.set_sort_col(s.sort.0 as i32);
    ui.set_sort_asc(s.sort.1);
    let n = s.san_loaded.len();
    ui.set_san_text(
        if n == 0 { "SAN search needs a separate scan of the shown certificates. This can take several minutes.".into() } else { format!("SANs loaded for {n} certificates") }.into(),
    );
    let h: Vec<SharedString> = HEADERS[s.tab].iter().map(|x| SharedString::from(*x)).collect();
    ui.set_headers(ModelRc::from(Rc::new(VecModel::from(h))));
    let cf: Vec<bool> = s.colf[s.tab].iter().map(|c| c.active()).collect();
    ui.set_col_filtered(ModelRc::from(Rc::new(VecModel::from(cf))));
    ui.set_count(format!("{} of {} shown", st.view.len(), st.rows.len()).into());
    ui.set_status(s.msg.as_str().into());
}

fn reapply(ui: &MainWindow, st: &Rc<RefCell<State>>, model: &RowsModel) {
    let mut s = st.borrow_mut();
    refresh(&mut s);
    sync(ui, &s);
    drop(s);
    ui.set_sel_row(-1);
    ui.set_hover_row(-1);
    model.n.reset();
}

/// Rebuilds the value list of the open filter panel (Excel style: only values that
/// pass all *other* filters, case-insensitive, sorted).
fn fp_list(ui: &MainWindow, st: &Rc<RefCell<State>>) {
    let mut g = st.borrow_mut();
    let s = &mut *g;
    let Some(fp) = s.fp.as_mut() else { return };
    let col = fp.col;
    let mut cf = s.colf[s.tab].clone();
    let own = std::mem::take(&mut cf[col]);
    let mut m: HashMap<String, (&str, usize)> = HashMap::new();
    for r in &s.stores[s.tab].rows {
        if matches(r, &s.filter, &cf) {
            let v = r.c[col].as_str();
            m.entry(v.to_lowercase()).or_insert((v, 0)).1 += 1;
        }
    }
    for k in &own.vals {
        m.entry(k.clone()).or_insert((k.as_str(), 0)); // keep selected values listed even if currently filtered out
    }
    let mut all: Vec<(String, &str, usize)> = m.into_iter().map(|(k, (d, c))| (k, d, c)).collect();
    if col == 0 {
        all.sort_by_key(|x| x.0.parse::<i64>().unwrap_or(0));
    } else {
        all.sort_by(|a, b| a.0.cmp(&b.0));
    }
    all.sort_by_key(|x| !own.vals.contains(&x.0)); // selected values first (stable)
    let q = ui.get_fp_vsearch().to_lowercase();
    let hits: Vec<&(String, &str, usize)> = all.iter().filter(|x| has(&x.0, &q)).collect();
    let n = hits.len();
    let vals: Vec<ValRow> = hits
        .iter()
        .take(500)
        .map(|x| ValRow { text: x.1.into(), count: x.2 as i32, checked: own.vals.contains(&x.0) })
        .collect();
    fp.shown = hits.iter().take(500).map(|x| x.0.clone()).collect();
    ui.set_fp_vals(ModelRc::from(Rc::new(VecModel::from(vals))));
    let more = if n > 500 { " – first 500 shown, use the search" } else { "" };
    ui.set_fp_info(format!("{n} values{more}").into());
}

fn terms(s: &str) -> Vec<String> {
    s.to_lowercase().split([',', ';']).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
}

fn csv(c: &str) -> String {
    if c.contains([';', '"', '\n', '\r']) { format!("\"{}\"", c.replace('"', "\"\"")) } else { c.to_string() }
}

/// Starts the parallel SAN scan for `ids` (issued tab): ids -> RequestID ranges (close ids are
/// merged), split into pieces, newest first, distributed over up to 8 connections.
fn start_san_scan(ui: &MainWindow, s: &mut State, tx: &mpsc::Sender<Msg>, ids: HashSet<i64>, auto: bool) {
    let mut v: Vec<i64> = ids.iter().copied().collect();
    v.sort_unstable();
    let build = |g: i64| {
        let (mut r, mut a, mut p) = (vec![], v[0], v[0]);
        for &x in &v[1..] {
            if x - p > g {
                r.push((a, p));
                a = x;
            }
            p = x;
        }
        r.push((a, p));
        r
    };
    let mut ranges = build(10);
    for g in [50, 250, 1000, 5000, 20000, 100000] {
        if ranges.len() <= 300 {
            break;
        }
        ranges = build(g);
    }
    let mut pieces = vec![];
    for (a, b) in ranges {
        let mut x = a;
        while x <= b {
            let e = (x + 4999).min(b);
            pieces.push((x, e));
            x = e + 1;
        }
    }
    pieces.sort_by(|a, b| b.0.cmp(&a.0));
    let n = pieces.len().clamp(1, 8);
    let mut per: Vec<Vec<(i32, i32)>> = vec![vec![]; n];
    for (i, p) in pieces.iter().enumerate() {
        per[i % n].push((p.0 as i32, p.1 as i32));
    }
    s.sans_loading = true;
    s.sans_pending = n;
    s.sans_done = 0;
    s.sans_total = ids.len();
    s.san_map.clear();
    s.san_err = None;
    s.progress = 0.0;
    s.started = Some(Instant::now());
    let what = if auto { "Resolving names (subject-less certificates)" } else { "Reading SANs" };
    s.msg = format!("{what} of {} certificates with {n} parallel connections…", ids.len());
    sync(ui, s);
    let (server, ids) = (s.server.clone(), std::sync::Arc::new(ids));
    for ranges in per {
        let (tx, server, ids) = (tx.clone(), server.clone(), ids.clone());
        std::thread::spawn(move || {
            let txp = tx.clone();
            let r = ca::load_sans(&server, &ranges, &ids, |d| {
                let _ = txp.send(Msg::SanProgress(d));
            });
            let _ = tx.send(Msg::SanPart(r));
        });
    }
}

fn main() {
    let ui = MainWindow::new().unwrap();
    ui.set_build(env!("BUILD_ID").into());
    let st = Rc::new(RefCell::new(State { sort: (0, false), progress: -1.0, ..Default::default() }));
    let model = Rc::new(RowsModel { st: st.clone(), n: ModelNotify::default() });
    ui.set_rows(ModelRc::from(model.clone()));
    sync(&ui, &st.borrow());
    let (tx, rx) = mpsc::channel::<Msg>();

    // ---- column widths ----
    let widths = Rc::new(VecModel::from(vec![80.0f32, 150.0, 190.0, 120.0, 120.0, 260.0, 250.0, 300.0, 0.0]));
    ui.set_widths(ModelRc::from(widths.clone()));
    ui.on_resize({
        let widths = widths.clone();
        move |k, d| {
            let k = k as usize;
            widths.set_row_data(k, (widths.row_data(k).unwrap_or(100.0) + d).max(40.0));
        }
    });
    ui.on_autofit({
        let (st, widths) = (st.clone(), widths.clone());
        move |k| {
            let k = k as usize;
            let s = st.borrow();
            let store = &s.stores[s.tab];
            let mut m = 0;
            for &i in &store.view {
                m = m.max(store.rows[i].c[k].chars().count());
            }
            // cells: ~6.6 px/char; header: bold text + sort arrow + filter button + resize grip
            let cells = m as f32 * 6.6 + 30.0;
            let head = HEADERS[s.tab][k].chars().count() as f32 * 7.6 + 70.0;
            widths.set_row_data(k, cells.max(head).clamp(50.0, 800.0));
        }
    });

    // ---- CA discovery ----
    {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(Msg::Cas(ca::list_cas()));
        });
    }
    ui.on_ca_selected({
        let (st, w) = (st.clone(), ui.as_weak());
        move |i| {
            let s = st.borrow();
            let i = i.max(0) as usize;
            let ca = if s.cas.len() > 1 { i.checked_sub(1).and_then(|j| s.cas.get(j)) } else { s.cas.get(i) };
            w.upgrade().unwrap().set_server(ca.map_or("", |x| x.as_str()).into());
        }
    });

    // ---- loading ----
    ui.on_load({
        let (st, tx, w, model) = (st.clone(), tx.clone(), ui.as_weak(), model.clone());
        move |server, limit, all| {
            let ui = w.upgrade().unwrap();
            let server = server.trim().to_string();
            let limit_n = if all { 0 } else { limit.trim().parse::<usize>().unwrap_or(0) };
            let mut s = st.borrow_mut();
            if server.is_empty() {
                s.msg = "Select or enter the CA as server\\CA name".into();
                return sync(&ui, &s);
            }
            let tab = s.tab;
            if s.stores[tab].loading {
                return;
            }
            s.server = server.clone();
            s.load_limit = limit_n;
            s.dirty = false;
            s.started = Some(Instant::now());
            let store = &mut s.stores[tab];
            store.rows.clear();
            store.view.clear();
            store.loading = true;
            s.msg = "Loading…".into();
            if tab == 0 {
                s.san_loaded.clear();
            }
            sync(&ui, &s);
            drop(s);
            model.n.reset();
            let (tx, kind) = (tx.clone(), if tab == 0 { Kind::Issued } else { Kind::Revoked });
            std::thread::spawn(move || {
                let r = ca::load(&server, kind, limit_n, |rows| {
                    let _ = tx.send(Msg::Batch(tab, rows));
                });
                let _ = tx.send(Msg::Done(tab, r));
            });
        }
    });

    ui.on_load_sans({
        let (st, tx, w) = (st.clone(), tx.clone(), ui.as_weak());
        move || {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            if s.server.is_empty() || s.sans_loading || s.tab != 0 || s.stores[0].rows.is_empty() {
                s.msg = "Load issued certificates first".into();
                return sync(&ui, &s);
            }
            // only the currently shown (filtered) certificates whose SANs are not known yet
            let st0 = &s.stores[0];
            let ids: HashSet<i64> =
                st0.view.iter().map(|&i| st0.rows[i].id).filter(|id| !s.san_loaded.contains(id)).collect();
            if ids.is_empty() {
                s.msg = "SANs are already loaded for all shown certificates".into();
                return sync(&ui, &s);
            }
            start_san_scan(&ui, &mut s, &tx, ids, false);
        }
    });

    // ---- tabs, sorting, filters ----
    ui.on_set_tab({
        let (st, w, model, widths) = (st.clone(), ui.as_weak(), model.clone(), widths.clone());
        move |t| {
            let ui = w.upgrade().unwrap();
            {
                let mut s = st.borrow_mut();
                if s.tab == t as usize {
                    return;
                }
                s.tab = t as usize;
                s.fp = None;
                // columns 7/8 differ between the tabs (SANs vs. revoked on / reason)
                let (w7, w8) = if s.tab == 0 { (300.0, 0.0) } else { (130.0, 170.0) };
                widths.set_row_data(7, w7);
                widths.set_row_data(8, w8);
            }
            ui.set_fp_col(-1);
            reapply(&ui, &st, &model);
        }
    });

    ui.on_sort({
        let (st, w, model) = (st.clone(), ui.as_weak(), model.clone());
        move |c| {
            let ui = w.upgrade().unwrap();
            {
                let mut s = st.borrow_mut();
                let c = c as usize;
                s.sort = if s.sort.0 == c { (c, !s.sort.1) } else { (c, c != 0 && c != 3 && c != 4) };
            }
            reapply(&ui, &st, &model);
        }
    });

    ui.on_filters_changed({
        let (st, w, model) = (st.clone(), ui.as_weak(), model.clone());
        move |g, ef, xt| {
            let ui = w.upgrade().unwrap();
            st.borrow_mut().filter = Filter {
                gen: g.to_lowercase().split_whitespace().map(String::from).collect(),
                ef: ca::parse_date(&ef),
                xt: ca::parse_date(&xt).map(|d| d + 1.0),
            };
            reapply(&ui, &st, &model);
        }
    });

    ui.on_clear_filters({
        let (st, w, model) = (st.clone(), ui.as_weak(), model.clone());
        move || {
            let ui = w.upgrade().unwrap();
            {
                let mut s = st.borrow_mut();
                s.filter = Filter::default();
                s.colf = Default::default();
                s.fp = None;
            }
            ui.set_fp_col(-1);
            reapply(&ui, &st, &model);
        }
    });

    // ---- column filter panel ----
    ui.on_open_filter({
        let (st, w) = (st.clone(), ui.as_weak());
        move |col| {
            let ui = w.upgrade().unwrap();
            let col = col as usize;
            {
                let mut s = st.borrow_mut();
                let cf = s.colf[s.tab][col].clone();
                ui.set_fp_title(HEADERS[s.tab][col].into());
                ui.set_fp_inc(cf.inc_raw.as_str().into());
                ui.set_fp_exc(cf.exc_raw.as_str().into());
                ui.set_fp_exclude(cf.val_exclude);
                ui.set_fp_vsearch("".into());
                s.fp = Some(Fp { col, shown: vec![] });
            }
            ui.set_fp_col(col as i32);
            fp_list(&ui, &st);
        }
    });
    ui.on_close_filter({
        let (st, w) = (st.clone(), ui.as_weak());
        move || {
            st.borrow_mut().fp = None;
            w.upgrade().unwrap().set_fp_col(-1);
        }
    });
    ui.on_fp_changed({
        let (st, w, model) = (st.clone(), ui.as_weak(), model.clone());
        move || {
            let ui = w.upgrade().unwrap();
            {
                let mut g = st.borrow_mut();
                let s = &mut *g;
                let Some(fp) = &s.fp else { return };
                let c = &mut s.colf[s.tab][fp.col];
                c.inc_raw = ui.get_fp_inc().to_string();
                c.exc_raw = ui.get_fp_exc().to_string();
                c.inc = terms(&c.inc_raw);
                c.exc = terms(&c.exc_raw);
                c.val_exclude = ui.get_fp_exclude();
            }
            reapply(&ui, &st, &model);
            fp_list(&ui, &st);
        }
    });
    ui.on_fp_search({
        let (st, w) = (st.clone(), ui.as_weak());
        move || fp_list(&w.upgrade().unwrap(), &st)
    });
    ui.on_fp_toggle({
        let (st, w, model) = (st.clone(), ui.as_weak(), model.clone());
        move |i, on| {
            let ui = w.upgrade().unwrap();
            {
                let mut g = st.borrow_mut();
                let s = &mut *g;
                let Some(fp) = &s.fp else { return };
                let Some(v) = fp.shown.get(i as usize) else { return };
                let c = &mut s.colf[s.tab][fp.col];
                if on { c.vals.insert(v.clone()); } else { c.vals.remove(v); }
            }
            reapply(&ui, &st, &model);
        }
    });
    ui.on_fp_select_shown({
        let (st, w, model) = (st.clone(), ui.as_weak(), model.clone());
        move || {
            let ui = w.upgrade().unwrap();
            {
                let mut g = st.borrow_mut();
                let s = &mut *g;
                let Some(fp) = &s.fp else { return };
                s.colf[s.tab][fp.col].vals.extend(fp.shown.iter().cloned());
            }
            reapply(&ui, &st, &model);
            fp_list(&ui, &st);
        }
    });
    ui.on_fp_clear({
        let (st, w, model) = (st.clone(), ui.as_weak(), model.clone());
        move || {
            let ui = w.upgrade().unwrap();
            {
                let mut g = st.borrow_mut();
                let s = &mut *g;
                let Some(fp) = &s.fp else { return };
                s.colf[s.tab][fp.col] = ColFilter::default();
            }
            ui.set_fp_inc("".into());
            ui.set_fp_exc("".into());
            ui.set_fp_exclude(false);
            reapply(&ui, &st, &model);
            fp_list(&ui, &st);
        }
    });

    // ---- open certificate ----
    ui.on_open_cert({
        let (st, tx, w) = (st.clone(), tx.clone(), ui.as_weak());
        move |i| {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            let store = &s.stores[s.tab];
            let Some(id) = store.view.get(i.max(0) as usize).map(|&r| store.rows[r].id) else { return };
            let server = s.server.clone();
            s.msg = format!("Opening certificate {id}…");
            sync(&ui, &s);
            drop(s);
            let tx = tx.clone();
            std::thread::spawn(move || {
                let m = match ca::fetch_cert(&server, id) {
                    Ok(der) => {
                        let p = std::env::temp_dir().join(format!("certbrowser-{id}.cer"));
                        match std::fs::write(&p, der) {
                            Ok(()) => match std::process::Command::new("rundll32.exe")
                                .arg("cryptext.dll,CryptExtOpenCER")
                                .arg(&p)
                                .spawn()
                            {
                                Ok(_) => format!("Opened certificate {id}"),
                                Err(e) => format!("Cannot start viewer: {e}"),
                            },
                            Err(e) => format!("Cannot write {}: {e}", p.display()),
                        }
                    }
                    Err(e) => format!("Open failed: {e}"),
                };
                let _ = tx.send(Msg::Info(m));
            });
        }
    });

    // ---- revoke ----
    ui.on_ask_revoke({
        let (st, w) = (st.clone(), ui.as_weak());
        move |i| {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            if s.tab != 0 {
                return;
            }
            let store = &s.stores[0];
            let Some(r) = store.view.get(i.max(0) as usize).map(|&x| &store.rows[x]) else { return };
            let text = format!("Request ID {}\n{}\nRequester: {}\nTemplate: {}\nValid until: {}", r.id, r.c[5], r.c[1], r.c[2], r.c[4]);
            let id = r.id;
            s.rv_pending = Some(id);
            ui.set_rv_text(text.into());
            ui.set_rv_reason(0);
            ui.set_rv_open(true);
        }
    });
    ui.on_do_revoke({
        let (st, tx, w) = (st.clone(), tx.clone(), ui.as_weak());
        move |reason| {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            let Some(id) = s.rv_pending.take() else { return };
            let server = s.server.clone();
            s.msg = format!("Revoking certificate {id}…");
            sync(&ui, &s);
            drop(s);
            let tx = tx.clone();
            std::thread::spawn(move || {
                let _ = tx.send(Msg::Revoked(id, ca::revoke(&server, id, reason.clamp(0, 6))));
            });
        }
    });

    // ---- export ----
    ui.on_export_csv({
        let (st, w) = (st.clone(), ui.as_weak());
        move || {
            let ui = w.upgrade().unwrap();
            let tab = st.borrow().tab;
            // Dialog first: it pumps messages, so no RefCell borrow may be held meanwhile.
            let Some(path) = rfd::FileDialog::new()
                .add_filter("CSV", &["csv"])
                .set_file_name(if tab == 0 { "issued-certificates.csv" } else { "revoked-certificates.csv" })
                .save_file()
            else {
                return;
            };
            let mut s = st.borrow_mut();
            let store = &s.stores[tab];
            let mut out = String::from("\u{feff}"); // BOM + ';' so German Excel opens it directly
            out += &HEADERS[tab].join(";");
            out += "\r\n";
            for &i in &store.view {
                let line: Vec<String> = store.rows[i].c.iter().take(HEADERS[tab].len()).map(|c| csv(c)).collect();
                out += &line.join(";");
                out += "\r\n";
            }
            let n = store.view.len();
            s.msg = match std::fs::write(&path, out) {
                Ok(()) => format!("Exported {n} rows to {}", path.display()),
                Err(e) => format!("Export failed: {e}"),
            };
            sync(&ui, &s);
        }
    });

    // Worker threads report through the channel; this timer applies results on the UI thread.
    let txt = tx.clone();
    let timer = Timer::default();
    let (w, st2, model2) = (ui.as_weak(), st.clone(), model.clone());
    timer.start(TimerMode::Repeated, Duration::from_millis(100), move || {
        let Some(ui) = w.upgrade() else { return };
        let mut changed = false;
        while let Ok(m) = rx.try_recv() {
            changed = true;
            let mut s = st2.borrow_mut();
            let el = s.started.map(|t| t.elapsed()).unwrap_or_default();
            match m {
                Msg::Batch(t, rows) => {
                    if t == 0 {
                        let known: Vec<i64> = rows.iter().filter(|r| r.san).map(|r| r.id).collect();
                        s.san_loaded.extend(known);
                    }
                    let (f, tab) = (s.filter.clone(), s.tab);
                    let cf = s.colf[t].clone();
                    let default_sort = s.sort == (0, false);
                    let store = &mut s.stores[t];
                    let base = store.rows.len();
                    store.rows.extend(rows);
                    let before = store.view.len();
                    if default_sort {
                        // server order == default sort: append without re-sorting
                        for i in base..store.rows.len() {
                            if matches(&store.rows[i], &f, &cf) {
                                store.view.push(i);
                            }
                        }
                    }
                    let added = store.view.len() - before;
                    if !default_sort {
                        s.dirty = true; // re-sorted at most once per second while loading
                    }
                    s.msg = format!("Loading… {} rows · {}", s.stores[t].rows.len(), dur(el));
                    drop(s);
                    if t == tab && added > 0 {
                        model2.n.row_added(before, added);
                    }
                }
                Msg::Done(t, res) => {
                    let ok = res.is_ok();
                    s.stores[t].loading = false;
                    s.dirty = false;
                    s.msg = match res {
                        Ok(()) => {
                            let n = s.stores[t].rows.len();
                            let lim = s.load_limit;
                            if lim > 0 && n >= lim {
                                format!("Loaded the newest {n} rows in {} – press \"Load all\" for the rest", dur(el))
                            } else {
                                format!("Loaded {n} rows in {}", dur(el))
                            }
                        }
                        Err(e) => format!("Error: {e}"),
                    };
                    if t == 0 && ok && !s.sans_loading {
                        // subject-less certificates (domain controllers): resolve names from SANs
                        let st0 = &s.stores[0];
                        let ids: HashSet<i64> =
                            st0.rows.iter().filter(|r| r.c[5].is_empty()).map(|r| r.id).filter(|id| !s.san_loaded.contains(id)).collect();
                        if !ids.is_empty() {
                            start_san_scan(&ui, &mut s, &txt, ids, true);
                        }
                    }
                    if t == s.tab {
                        refresh(&mut s);
                        drop(s);
                        model2.n.reset();
                    }
                }
                Msg::SanProgress(d) => {
                    s.sans_done += d;
                    let (done, total) = (s.sans_done, s.sans_total.max(1));
                    s.progress = (done as f32 / total as f32).min(1.0);
                    let eta = if done > 0 { el.mul_f64((total.saturating_sub(done)) as f64 / done as f64) } else { Duration::ZERO };
                    s.msg = format!(
                        "Scanning SANs… {done} / {total} ({}%) · {} elapsed · ~{} left",
                        (s.progress * 100.0) as u32,
                        dur(el),
                        dur(eta)
                    );
                }
                Msg::SanPart(res) => {
                    s.sans_pending = s.sans_pending.saturating_sub(1);
                    match res {
                        Ok(m) => s.san_map.extend(m),
                        Err(e) => {
                            s.san_err.get_or_insert(e);
                        }
                    }
                    if s.sans_pending == 0 {
                        s.sans_loading = false;
                        s.progress = -1.0;
                        if let Some(e) = s.san_err.take() {
                            s.msg = format!("SAN scan failed: {e}");
                        } else {
                            let map = std::mem::take(&mut s.san_map);
                            for r in s.stores[0].rows.iter_mut() {
                                if let Some(x) = map.get(&r.id) {
                                    r.c[7] = x.clone();
                                    if r.c[5].is_empty() && !x.is_empty() {
                                        r.c[5] = ca::first_name(x);
                                    }
                                }
                            }
                            let found = map.values().filter(|x| !x.is_empty()).count();
                            s.san_loaded.extend(map.keys().copied());
                            s.msg = format!("SANs read for {} certificates ({found} with SAN) in {}", map.len(), dur(el));
                            if s.tab == 0 {
                                refresh(&mut s);
                                drop(s);
                                model2.n.reset();
                            }
                        }
                    }
                }
                Msg::Info(m) => s.msg = m,
                Msg::Revoked(id, res) => match res {
                    Ok(()) => {
                        s.stores[0].rows.retain(|r| r.id != id);
                        s.san_loaded.remove(&id);
                        s.msg = format!("Certificate {id} revoked. Reload the Revoked Certificates tab to see it.");
                        if s.tab == 0 {
                            refresh(&mut s);
                            drop(s);
                            model2.n.reset();
                        }
                    }
                    Err(e) => s.msg = format!("Revoke failed: {e}"),
                },
                Msg::Cas(res) => {
                    if let Ok(v) = res {
                        if !v.is_empty() {
                            let mut items: Vec<SharedString> = Vec::new();
                            if v.len() > 1 {
                                items.push("Select CA…".into());
                            } else {
                                ui.set_server(v[0].as_str().into());
                            }
                            items.extend(v.iter().map(|x| SharedString::from(x.as_str())));
                            ui.set_cas(ModelRc::from(Rc::new(VecModel::from(items))));
                            ui.set_ca_index(0);
                            s.cas = v;
                        }
                    }
                }
            }
        }
        {
            let mut s = st2.borrow_mut();
            let loading = s.stores.iter().any(|x| x.loading);
            if s.dirty && loading && s.last_refresh.map_or(true, |t| t.elapsed() > Duration::from_millis(1000)) {
                refresh(&mut s);
                s.dirty = false;
                s.last_refresh = Some(Instant::now());
                drop(s);
                model2.n.reset();
                changed = true;
            }
        }
        if changed {
            sync(&ui, &st2.borrow());
        }
    });

    ui.run().unwrap();
}
