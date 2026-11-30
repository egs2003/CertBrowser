#![cfg_attr(all(not(debug_assertions), windows), windows_subsystem = "windows")]
mod ca;

use ca::{Kind, Row};
use slint::{Model, ModelNotify, ModelRc, ModelTracker, SharedString, Timer, TimerMode, VecModel};
use std::{cell::RefCell, cmp::Ordering, collections::HashMap, rc::Rc, sync::mpsc, time::Duration};

slint::include_modules!();

const HEADERS: [[&str; 8]; 2] = [
    ["Request ID", "Requester", "Template", "Effective", "Expiration", "Common Name", "Hash", "SANs"],
    ["Request ID", "Requester", "Template", "Submitted", "Status", "Common Name", "Error code", "Disposition"],
];

#[derive(Default)]
struct Store {
    rows: Vec<Row>,
    view: Vec<usize>,
    loading: bool,
    sans: bool,
}

#[derive(Clone, Default)]
struct Filter {
    gen: Vec<String>,
    not: Vec<String>,
    req: String,
    tpl: String,
    san: String,
    ef: Option<f64>,
    et: Option<f64>,
    xf: Option<f64>,
    xt: Option<f64>,
}

#[derive(Default)]
struct State {
    tab: usize,
    stores: [Store; 2],
    sort: (usize, bool), // (column, ascending); default Request ID descending
    filter: Filter,
    server: String,
    msg: String,
    sans_loading: bool,
    cas: Vec<String>,
}

enum Msg {
    Batch(usize, Vec<Row>),
    Done(usize, Result<(), String>),
    Sans(Result<HashMap<i64, String>, String>),
    Cas(Result<Vec<String>, String>),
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
        Some(RowData { c0: g(0), c1: g(1), c2: g(2), c3: g(3), c4: g(4), c5: g(5), c6: g(6), c7: g(7) })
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

fn matches(r: &Row, f: &Filter, tab: usize) -> bool {
    has(&r.c[1], &f.req)
        && has(&r.c[2], &f.tpl)
        && (tab != 0 || has(&r.c[7], &f.san))
        && f.ef.map_or(true, |v| r.d3 >= v)
        && f.et.map_or(true, |v| r.d3 < v)
        && f.xf.map_or(true, |v| r.d4 >= v)
        && f.xt.map_or(true, |v| r.d4 < v)
        && f.gen.iter().all(|t| r.c.iter().any(|c| has(c, t)))
        && !f.not.iter().any(|t| r.c.iter().any(|c| has(c, t)))
}

fn ci(a: &str, b: &str) -> Ordering {
    a.bytes().map(|x| x.to_ascii_lowercase()).cmp(b.bytes().map(|x| x.to_ascii_lowercase()))
}

fn refresh(s: &mut State) {
    let (f, tab, (col, asc)) = (s.filter.clone(), s.tab, s.sort);
    let st = &mut s.stores[tab];
    let rows = &st.rows;
    let mut view: Vec<usize> = (0..rows.len()).filter(|&i| matches(&rows[i], &f, tab)).collect();
    view.sort_by(|&a, &b| {
        let (a, b) = (&rows[a], &rows[b]);
        let o = match col {
            0 => a.id.cmp(&b.id),
            3 => a.d3.total_cmp(&b.d3),
            4 if tab == 0 => a.d4.total_cmp(&b.d4),
            _ => ci(&a.c[col], &b.c[col]),
        };
        if asc { o } else { o.reverse() }
    });
    st.view = view;
}

fn sync(ui: &MainWindow, s: &State) {
    let st = &s.stores[s.tab];
    ui.set_busy(s.stores.iter().any(|x| x.loading) || s.sans_loading);
    ui.set_tab(s.tab as i32);
    ui.set_sort_col(s.sort.0 as i32);
    ui.set_sort_asc(s.sort.1);
    ui.set_sans_loaded(s.stores[0].sans);
    let h: Vec<SharedString> = HEADERS[s.tab].iter().map(|x| SharedString::from(*x)).collect();
    ui.set_headers(ModelRc::from(Rc::new(VecModel::from(h))));
    ui.set_count(format!("{} of {} shown", st.view.len(), st.rows.len()).into());
    ui.set_status(s.msg.as_str().into());
}

fn csv(c: &str) -> String {
    if c.contains([';', '"', '\n', '\r']) { format!("\"{}\"", c.replace('"', "\"\"")) } else { c.to_string() }
}

fn main() {
    let ui = MainWindow::new().unwrap();
    let st = Rc::new(RefCell::new(State { sort: (0, false), ..Default::default() }));
    let model = Rc::new(RowsModel { st: st.clone(), n: ModelNotify::default() });
    ui.set_rows(ModelRc::from(model.clone()));
    sync(&ui, &st.borrow());
    let (tx, rx) = mpsc::channel::<Msg>();

    let widths = Rc::new(VecModel::from(vec![80.0f32, 150.0, 200.0, 120.0, 120.0, 190.0, 250.0, 300.0]));
    ui.set_widths(ModelRc::from(widths.clone()));
    ui.on_resize(move |k, d| {
        let k = k as usize;
        widths.set_row_data(k, (widths.row_data(k).unwrap_or(100.0) + d).max(40.0));
    });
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

    ui.on_load({
        let (st, tx, w, model) = (st.clone(), tx.clone(), ui.as_weak(), model.clone());
        move |server| {
            let ui = w.upgrade().unwrap();
            let server = server.trim().to_string();
            let mut s = st.borrow_mut();
            if server.is_empty() {
                s.msg = "Enter the CA as server\\CA name".into();
                return sync(&ui, &s);
            }
            let tab = s.tab;
            if s.stores[tab].loading {
                return;
            }
            s.server = server.clone();
            let store = &mut s.stores[tab];
            store.rows.clear();
            store.view.clear();
            store.loading = true;
            store.sans = false;
            s.msg = "Loading…".into();
            sync(&ui, &s);
            drop(s);
            model.n.reset();
            let (tx, kind) = (tx.clone(), if tab == 0 { Kind::Issued } else { Kind::Failed });
            std::thread::spawn(move || {
                let r = ca::load(&server, kind, |rows| {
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
            if s.server.is_empty() || s.sans_loading || s.stores[0].rows.is_empty() {
                s.msg = "Load issued certificates first".into();
                return sync(&ui, &s);
            }
            s.sans_loading = true;
            s.msg = "Scanning extensions for SANs… this can take several minutes".into();
            sync(&ui, &s);
            let (server, tx) = (s.server.clone(), tx.clone());
            std::thread::spawn(move || {
                let _ = tx.send(Msg::Sans(ca::load_sans(&server)));
            });
        }
    });

    ui.on_set_tab({
        let (st, w, model) = (st.clone(), ui.as_weak(), model.clone());
        move |t| {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            if s.tab == t as usize {
                return;
            }
            s.tab = t as usize;
            if s.tab == 1 && s.sort.0 == 4 {
                s.sort = (0, false);
            }
            refresh(&mut s);
            sync(&ui, &s);
            drop(s);
            model.n.reset();
        }
    });

    ui.on_sort({
        let (st, w, model) = (st.clone(), ui.as_weak(), model.clone());
        move |c| {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            let c = c as usize;
            s.sort = if s.sort.0 == c { (c, !s.sort.1) } else { (c, c != 0 && c != 3 && c != 4) };
            refresh(&mut s);
            sync(&ui, &s);
            drop(s);
            model.n.reset();
        }
    });

    ui.on_filters_changed({
        let (st, w, model) = (st.clone(), ui.as_weak(), model.clone());
        move |g, r, t, sn, ef, et, xf, xt, nt| {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            s.filter = Filter {
                gen: g.to_lowercase().split_whitespace().map(String::from).collect(),
                not: nt.to_lowercase().split([',', ';']).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
                req: r.trim().to_lowercase(),
                tpl: t.trim().to_lowercase(),
                san: sn.trim().to_lowercase(),
                ef: ca::parse_date(&ef),
                et: ca::parse_date(&et).map(|d| d + 1.0),
                xf: ca::parse_date(&xf),
                xt: ca::parse_date(&xt).map(|d| d + 1.0),
            };
            refresh(&mut s);
            sync(&ui, &s);
            drop(s);
            model.n.reset();
        }
    });

    ui.on_export_csv({
        let (st, w) = (st.clone(), ui.as_weak());
        move || {
            let ui = w.upgrade().unwrap();
            let tab = st.borrow().tab;
            // Dialog first: it pumps messages, so no RefCell borrow may be held meanwhile.
            let Some(path) = rfd::FileDialog::new()
                .add_filter("CSV", &["csv"])
                .set_file_name(if tab == 0 { "issued-certificates.csv" } else { "failed-requests.csv" })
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
                let line: Vec<String> = store.rows[i].c.iter().map(|c| csv(c)).collect();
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
    let timer = Timer::default();
    let (w, st2, model2) = (ui.as_weak(), st.clone(), model.clone());
    timer.start(TimerMode::Repeated, Duration::from_millis(100), move || {
        let Some(ui) = w.upgrade() else { return };
        let mut changed = false;
        while let Ok(m) = rx.try_recv() {
            changed = true;
            let mut s = st2.borrow_mut();
            match m {
                Msg::Batch(t, rows) => {
                    let (f, tab) = (s.filter.clone(), s.tab);
                    let default_sort = s.sort == (0, false);
                    let store = &mut s.stores[t];
                    let base = store.rows.len();
                    store.rows.extend(rows);
                    let before = store.view.len();
                    if default_sort {
                        // server order == default sort: append without re-sorting
                        for i in base..store.rows.len() {
                            if matches(&store.rows[i], &f, t) {
                                store.view.push(i);
                            }
                        }
                    }
                    let added = store.view.len() - before;
                    s.msg = format!("Loading… {} rows", s.stores[t].rows.len());
                    drop(s);
                    if t == tab && added > 0 {
                        model2.n.row_added(before, added);
                    }
                }
                Msg::Done(t, res) => {
                    s.stores[t].loading = false;
                    s.msg = match res {
                        Ok(()) => format!("Loaded {} rows", s.stores[t].rows.len()),
                        Err(e) => format!("Error: {e}"),
                    };
                    if t == s.tab {
                        refresh(&mut s);
                        drop(s);
                        model2.n.reset();
                    }
                }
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
                Msg::Sans(res) => {
                    s.sans_loading = false;
                    match res {
                        Ok(map) => {
                            for r in s.stores[0].rows.iter_mut() {
                                if let Some(x) = map.get(&r.id) {
                                    r.c[7] = x.clone();
                                }
                            }
                            s.stores[0].sans = true;
                            s.msg = format!("SANs found for {} certificates", map.len());
                            if s.tab == 0 {
                                refresh(&mut s);
                                drop(s);
                                model2.n.reset();
                            }
                        }
                        Err(e) => s.msg = format!("SAN scan failed: {e}"),
                    }
                }
            }
        }
        if changed {
            sync(&ui, &st2.borrow());
        }
    });

    ui.run().unwrap();
}
