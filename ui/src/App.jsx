import { Component, useEffect, useMemo, useRef, useState } from "react";
import { Hardware } from "./EquipmentArt";
import {
  Activity,
  AlertTriangle,
  Bell,
  Boxes,
  ChevronLeft,
  ChevronDown,
  CircleGauge,
  Clock3,
  Command,
  Cpu,
  Gauge,
  Globe2,
  History,
  Languages,
  LayoutDashboard,
  Menu,
  Network,
  Pin,
  Play,
  Pause,
  Radar,
  RefreshCw,
  Route,
  Search,
  Server,
  Settings,
  ShieldAlert,
  Sparkles,
  Terminal,
  Wifi,
  WifiOff,
  Wrench,
  X,
  Zap,
  CheckCircle2,
  TrendingUp,
  Eye,
  UserCog,
  MonitorUp,
  Database,
  SlidersHorizontal,
  ArrowUpRight,
  Upload,
  Download,
  FileJson,
  FileSpreadsheet,
  LogOut,
  LockKeyhole,
  UserPlus,
  Users,
  TableProperties,
  Grid2X2,
  Plus,
  ArrowUpDown,
  Copy,
  Volume2,
  VolumeX,
  Tag,
  Trash2,
  Pencil,
  Camera,
  Laptop,
  Smartphone,
  Printer,
  Router,
  HardDrive,
  Cloud,
  Tv,
  Radio,
  Lightbulb,
  Thermometer,
  Lock,
  Video,
  Headphones,
  Gamepad2,
  Building2,
  PlugZap,
  MoreHorizontal,
  Palette,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  Bar,
  BarChart,
} from "recharts";
import { api, query } from "./api";
import { translator } from "./i18n";
import { AuditLog, HealthStrip, OperationsOverview, ReportMethod, ReportsPage, useHistoryReport } from "./Operations";
import { deviceMonitoringKey, monitoringHealth, percent } from "./monitoring";

const navItems = [
  ["dashboard", LayoutDashboard],
  ["devices", Server],
  ["viewer", CircleGauge],
  ["history", History],
  ["alerts", Bell],
  ["reports", FileSpreadsheet],
  ["tools", Wrench],
  ["settings", Settings],
];
const statusIcons = {
  online: Wifi,
  offline: WifiOff,
  unstable: Activity,
  new: Sparkles,
  critical: ShieldAlert,
  pinned: Pin,
  total: Boxes,
};
const categoryIcons = {
  boxes: Boxes,
  server: Server,
  camera: Eye,
  wifi: Wifi,
  shield: ShieldAlert,
  tag: Tag,
  laptop: Laptop,
  phone: Smartphone,
  printer: Printer,
  router: Router,
  storage: HardDrive,
  cloud: Cloud,
  tv: Tv,
  radio: Radio,
  light: Lightbulb,
  sensor: Thermometer,
  lock: Lock,
  video: Video,
  audio: Headphones,
  gaming: Gamepad2,
  building: Building2,
  power: PlugZap,
};
const categoryIconOptions = Object.keys(categoryIcons);
const statusOrder = [
  "offline",
  "unstable",
  "new",
  "critical",
  "online",
  "total",
];

function useRoute() {
  const getRoute = () =>
    (location.hash.replace("#/", "") || "dashboard").split("/");
  const [[route, detail], setRoute] = useState(getRoute);
  useEffect(() => {
    const onChange = () => setRoute(getRoute());
    addEventListener("hashchange", onChange);
    return () => removeEventListener("hashchange", onChange);
  }, []);
  return [
    route,
    (next) => {
      location.hash = `#/${next}`;
    },
    detail || "",
  ];
}

function Logo() {
  return (
    <div className="brand-lockup">
      <div className="brand-mark"><img src="./icons/homeii-192.png" alt="" /></div>
      <div>
        <strong>
          HOME<span>ii</span>
        </strong>
        <small>NETWORK INTELLIGENCE</small>
      </div>
    </div>
  );
}

class PageErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { failed: false };
  }

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch(error, details) {
    console.error("HOMEii page render failed", error, details);
  }

  async switchUser() {
    try {
      await api("/auth/logout", { method: "POST" });
    } finally {
      location.hash = "#/viewer";
      location.reload();
    }
  }

  render() {
    if (!this.state.failed) return this.props.children;
    const hebrew = document.documentElement.lang !== "en";
    return (
      <div className="page-recovery" role="alert">
        <Logo />
        <AlertTriangle />
        <h1>{hebrew ? "לא ניתן להציג את המסך" : "This screen could not be displayed"}</h1>
        <p>
          {hebrew
            ? "אירעה שגיאת תצוגה. ניתן לנסות שוב או להתנתק ולהחליף משתמש."
            : "A display error occurred. Try again or sign out and switch user."}
        </p>
        <div>
          <button className="button primary" onClick={() => location.reload()}>
            <RefreshCw />
            {hebrew ? "נסה שוב" : "Try again"}
          </button>
          <button className="button danger" onClick={() => this.switchUser()}>
            <LogOut />
            {hebrew ? "התנתק והחלף משתמש" : "Sign out and switch user"}
          </button>
        </div>
      </div>
    );
  }
}

function StatusDot({ status }) {
  return <span className={`status-dot ${status}`} aria-label={status} />;
}
function CategoryIcon({ name, category, size = 20 }) {
  if (category !== undefined) {
    const alias = { shield: "security", phone: "mobile", storage: "nas", radio: "wifi", lock: "door", video: "media" };
    const override = name && name !== "boxes" && name !== "tag" ? alias[name] || name : "";
    return <Hardware name={category || ""} override={override} size={size} />;
  }
  const Icon = categoryIcons[name] || Boxes;
  return <Icon size={size} />;
}

function TimeAgo({ timestamp, language }) {
  if (!timestamp) return <span>—</span>;
  const seconds = Math.max(0, Math.round(Date.now() / 1000 - timestamp));
  const units =
    language === "he"
      ? [
          [86400, "ימים", "יום"],
          [3600, "שעות", "שעה"],
          [60, "דקות", "דקה"],
          [1, "שניות", "שנייה"],
        ]
      : [
          [86400, "days", "day"],
          [3600, "hours", "hour"],
          [60, "minutes", "minute"],
          [1, "seconds", "second"],
        ];
  const [size, label, singular] = units.find(([size]) => seconds >= size) || units.at(-1);
  const count = Math.floor(seconds / size);
  return (
    <span>
      {count} {count === 1 ? singular : label}
    </span>
  );
}

function KpiCard({ type, value, label, onClick }) {
  const Icon = statusIcons[type] || Gauge;
  return (
    <button className={`kpi-card tone-${type}`} onClick={onClick}>
      <div className="kpi-head">
        <span className="icon-box">
          <Icon size={18} />
        </span>
        <span className="micro-label">{label}</span>
      </div>
      <div className="kpi-value">{value ?? 0}</div>
      <div className="kpi-foot">
        <span className="pulse-line" />
        <ChevronLeft size={16} />
      </div>
    </button>
  );
}

function Empty({ t }) {
  return (
    <div className="empty">
      <Radar size={38} />
      <p>{t("noData")}</p>
    </div>
  );
}

function AvailabilityStrip({ series = [], status = "unknown", t }) {
  const history = Array.isArray(series) ? series.filter(Boolean).slice(-24) : [];
  const values = history.length
    ? [
        ...Array.from({ length: Math.max(0, 24 - history.length) }, () => ({ availability_pct: null })),
        ...history,
      ]
    : Array.from({ length: 24 }, (_, index) => ({
        availability_pct: null,
        state: "unknown",
        ts: Math.floor(Date.now() / 3600000) * 3600 - (23 - index) * 3600,
      }));
  return (
    <div
      className="availability-strip"
      title={t ? t("availability24h") : "24h availability"}
    >
      {values.map((item, index) => {
        const raw = item.inferred ? null : item.availability_pct ?? item.availability;
        const pct = raw === null || raw === undefined ? null : Number(raw);
        const hour = item.ts
          ? new Date(Number(item.ts) * 1000).toLocaleTimeString([], {
              hour: "2-digit",
              minute: "2-digit",
            })
          : `${String(index).padStart(2, "0")}:00`;
        const incidents = Number(item.offline_events || 0);
        return (
          <span
            key={item.ts || index}
            title={`${hour} · ${pct === null ? "—" : `${Math.round(pct)}%`} · ${incidents}${item.inferred ? ` · ${t ? t("currentStateEstimate") : "current-state estimate"}` : ""}`}
            className={
              pct === null
                ? "unknown"
                : pct >= 99
                  ? "good"
                  : pct >= 60
                    ? "warn"
                    : "bad"
            }
          />
        );
      })}
    </div>
  );
}

function outageUrgency(lastSeen) {
  const seconds = Math.max(
    0,
    Math.floor(Date.now() / 1000 - Number(lastSeen || Date.now() / 1000)),
  );
  if (seconds >= 7 * 86400) return 6;
  if (seconds >= 86400) return 5;
  if (seconds >= 12 * 3600) return 4;
  if (seconds >= 6 * 3600) return 3;
  if (seconds >= 3 * 3600) return 2;
  if (seconds >= 3600) return 1;
  return 0;
}

function Dashboard({ data, t, setRoute, language, currentUser, health }) {
  const preferenceKey = `homeii-dashboard-${currentUser?.id || currentUser?.username || "default"}`;
  const [preferences, setPreferences] = useState(() => {
    try { return JSON.parse(localStorage.getItem(preferenceKey)) || {}; } catch { return {}; }
  });
  const updatePreferences = (patch) => {
    const next = { ...preferences, ...patch };
    setPreferences(next);
    try { localStorage.setItem(preferenceKey, JSON.stringify(next)); } catch { /* Storage may be disabled. */ }
  };
  const personalDevices = (data.devices || []).filter(device =>
    !device.quarantined && !device.trashed_at && !device.ignored &&
    (!preferences.category || device.category === preferences.category) &&
    (!preferences.pinnedOnly || device.pinned) &&
    (!preferences.problemsOnly || ["offline", "unstable", "unknown"].includes(device.status))
  ).sort((a, b) => Number(Boolean(b.critical)) - Number(Boolean(a.critical)) ||
    Number(a.status === "online") - Number(b.status === "online") ||
    (a.display_name || a.ip).localeCompare(b.display_name || b.ip));
  const categories = [...new Set((data.devices || []).map(device => device.category).filter(Boolean))].sort();
  const { viewer } = data;
  const devices = (data.devices || []).filter(
    (device) => !device.quarantined && !device.trashed_at,
  );
  const recentlyJoined = devices
    .filter((device) => Number(device.first_seen || 0) > 0)
    .sort((left, right) => Number(right.first_seen || 0) - Number(left.first_seen || 0))
    .slice(0, 5);
  const chartData = (viewer?.summary?.series || []).map((point) => ({
    time: new Date(Number(point.ts || 0) * 1000).toLocaleTimeString(
      language === "he" ? "he-IL" : "en-US",
      { hour: "2-digit", minute: "2-digit" },
    ),
    availability: point.inferred ? null : Number(point.availability_pct || 0),
  }));
  return (
    <div className="page-stack overview-page">
      <OperationsOverview data={data} t={t} setRoute={setRoute} health={health}>
        <article className="panel overview-trend">
          <div className="section-heading">
            <div><h2>{t("uptimeTrend")}</h2><p>{t("last24h")}</p></div>
            <span className="simple-score">{percent(chartData.some(point => point.availability != null) ? viewer?.summary?.availability_24h : null)}</span>
          </div>
          <div className="chart-wrap">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData}>
                <defs><linearGradient id="overviewAvailability" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="var(--chart-accent)" stopOpacity=".5"/><stop offset="1" stopColor="var(--chart-accent)" stopOpacity="0"/></linearGradient></defs>
                <CartesianGrid stroke="var(--chart-grid)" vertical={false}/>
                <XAxis dataKey="time" stroke="var(--chart-axis)" tickLine={false} axisLine={false} minTickGap={28}/>
                <YAxis domain={[0, 100]} hide/>
                <Tooltip contentStyle={{ background: "var(--chart-tooltip)", border: "1px solid var(--line)", borderRadius: 12 }}/>
                <Area type="monotone" dataKey="availability" name={t("availabilityEstimate")} stroke="var(--chart-accent)" strokeWidth={3} fill="url(#overviewAvailability)"/>
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </article>
      </OperationsOverview>
      <details className="panel personal-dashboard">
        <summary>{t("personalDashboard")} <ChevronDown /></summary>
        <div className="section-heading">
          <div><h2>{t("personalDashboard")}</h2><p>{t("personalDashboardHelp")}</p></div>
          <button className="button" onClick={() => setRoute("devices")}>{t("devices")} <ChevronLeft /></button>
        </div>
        <div className="personal-controls">
          <label>{t("category")}<select value={preferences.category || ""} onChange={event => updatePreferences({ category: event.target.value })}>
            <option value="">{t("allCategories")}</option>
            {categories.map(category => <option key={category} value={category}>{category}</option>)}
          </select></label>
          <label><input type="checkbox" checked={Boolean(preferences.pinnedOnly)} onChange={event => updatePreferences({ pinnedOnly: event.target.checked })}/>{t("pinnedOnly")}</label>
          <label><input type="checkbox" checked={Boolean(preferences.problemsOnly)} onChange={event => updatePreferences({ problemsOnly: event.target.checked })}/>{t("problemsOnly")}</label>
          <label><input type="checkbox" checked={Boolean(preferences.compact)} onChange={event => updatePreferences({ compact: event.target.checked })}/>{t("compactDisplay")}</label>
          <span>{personalDevices.length} {t("devices")}</span>
        </div>
        <div className={`personal-monitor-grid ${preferences.compact ? "compact" : ""}`}>
          {personalDevices.map(device => <button className={`personal-monitor state-${device.status} ${device.critical ? "critical" : ""} ${deviceMonitoringKey(device) === "monitorPaused" ? "state-paused" : ""}`} key={device.ip} onClick={() => setRoute(`devices/${encodeURIComponent(device.ip)}`)}>
            <div><StatusDot status={device.status}/><strong>{device.display_name || device.name || device.ip}</strong><span>{t(device.status)}</span></div>
            <small><bdi>{device.ip}</bdi> · {device.category || t("uncategorized")}</small>
            {!preferences.compact && <AvailabilityStrip series={device.availability_series || []} status={device.status} t={t}/>}
            <small>{t("last24h")}: {device.availability_history_samples > 0 && device.availability_24h != null ? `${Number(device.availability_24h).toFixed(1)}%` : "—"}</small>
          </button>)}
        </div>
        {!personalDevices.length && <Empty t={t}/>}
      </details>

      <details className="panel overview-recent">
        <summary>{t("recentlyAdded")} <ChevronDown /></summary>
        <div className="recent-inline-list">
          {recentlyJoined.map((device) => (
            <button key={device.ip} onClick={() => setRoute(`devices/${encodeURIComponent(device.ip)}`)}>
              <CategoryIcon name={device.category_icon || "boxes"} category={device.category || ""} size={32}/>
              <span><strong>{device.display_name || device.name || device.ip}</strong><small>{device.category || t("uncategorized")}</small></span>
              <TimeAgo timestamp={device.first_seen} language={language}/>
            </button>
          ))}
          {!recentlyJoined.length && <Empty t={t}/>}
        </div>
      </details>
    </div>
  );
}

function Viewer({
  data,
  t,
  language,
  refresh,
  alertSound,
  setAlertSound,
  currentUser,
  health,
}) {
  const preferenceKey = `homeii-control-room-${currentUser?.id || currentUser?.username || "default"}`;
  const defaults = { layout: "split", density: "compact", showSummary: false, showTrend: false, showJournal: false, hiddenCategories: [] };
  const [preferences, setPreferences] = useState(() => {
    try { return { ...defaults, ...JSON.parse(localStorage.getItem(preferenceKey) || "{}") }; } catch { return defaults; }
  });
  const [customizing, setCustomizing] = useState(false);
  const updatePreferences = patch => {
    const next = { ...preferences, ...patch };
    setPreferences(next);
    try { localStorage.setItem(preferenceKey, JSON.stringify(next)); } catch { /* Browser storage can be unavailable. */ }
  };
  const allCategories = data.viewer?.categories || [];
  const hiddenCategories = Array.isArray(preferences.hiddenCategories) ? preferences.hiddenCategories : [];
  const categories = allCategories.filter(item => !hiddenCategories.includes(item.category));
  const [selected, setSelected] = useState(null);
  const [categoryCheck, setCategoryCheck] = useState(null);
  const devices = (data.devices || []).filter(
    (device) => !device.quarantined && !device.trashed_at && !hiddenCategories.includes(device.category || ""),
  );
  const activeAlerts = (data.alerts || []).filter(
    (alert) => alert.status === "open",
  );
  const unacknowledged = activeAlerts.filter((alert) => !alert.acknowledged_at);
  const problemDevices = devices
    .filter((device) => ["offline", "unstable"].includes(device.status))
    .sort(
      (left, right) =>
        Number(Boolean(right.critical)) - Number(Boolean(left.critical)) ||
        Number(left.last_seen || 0) - Number(right.last_seen || 0),
    );
  const offlineDevices = devices
    .filter((device) => device.status === "offline")
    .map((device) => ({
      ...device,
      urgency: outageUrgency(device.offline_since || device.last_seen),
    }))
    .sort(
      (left, right) =>
        Number(Boolean(right.critical)) - Number(Boolean(left.critical)) ||
        right.urgency - left.urgency ||
        Number(left.last_seen || 0) - Number(right.last_seen || 0),
    );
  const visibleOfflineDevices = offlineDevices;
  const offlineGroups = Object.entries(
    visibleOfflineDevices.reduce((groups, device) => {
      const category = device.category || t("uncategorized");
      (groups[category] ||= []).push(device);
      return groups;
    }, {}),
  ).sort(([, left], [, right]) => Number(Boolean(right[0].critical)) - Number(Boolean(left[0].critical)) || right[0].urgency - left[0].urgency);
  const canManageAlerts =
    currentUser?.role === "admin" ||
    (currentUser?.role === "user" && Boolean(currentUser?.can_manage_alerts));
  const fleetSeries = (data.viewer?.summary?.series || []).map((point) => ({
    hour: new Date(Number(point.ts) * 1000).toLocaleTimeString(
      language === "he" ? "he-IL" : "en-US",
      { hour: "2-digit", minute: "2-digit" },
    ),
    availability: point.inferred ? null : Number(point.availability_pct || 0),
    incidents:
      Number(point.offline_events || 0) + Number(point.unstable_events || 0),
  }));
  const overallAvailability = data.viewer?.summary?.availability_24h;
  const acknowledgeAlert = async (id) => {
    await api(`/acknowledge_alert/${id}`, { method: "POST" });
    await refresh();
  };
  const selectedDevices = selected !== null
    ? devices.filter(device => (device.category || "") === selected)
    : [];
  const selectedCategory = categories.find(
    (item) => item.category === selected,
  );
  const categoryTrend = (selectedCategory?.series || []).map(
    (point, index) => ({
      hour: `${String(index).padStart(2, "0")}:00`,
      availability: point.inferred ? null : Number(point.availability_pct || 0),
      disconnects: Number(point.offline_events || 0),
    }),
  );
  const categoryRanking = selectedDevices
    .map((device) => ({
      ...device,
      disconnects: (device.availability_series || []).reduce(
        (sum, point) => sum + Number(point.offline_events || 0),
        0,
      ),
      availability: Number(device.availability_24h ?? 0),
    }))
    .sort(
      (a, b) =>
        b.disconnects - a.disconnects || a.availability - b.availability,
    )
    .slice(0, 5);
  const lastCategoryCheck = Math.max(
    0,
    ...selectedDevices.map((device) =>
      Number(device.updated_at || device.last_seen || 0),
    ),
  );
  const checkCategory = async () => {
    if (selected === null || !selected) return;
    setCategoryCheck({ running: true });
    await api(`/categories/${encodeURIComponent(selected)}/check`, {
      method: "POST",
    });
    const poll = setInterval(async () => {
      const result = await api(
        `/categories/${encodeURIComponent(selected)}/check`,
      );
      setCategoryCheck(result.state);
      if (!result.state?.running) clearInterval(poll);
    }, 1200);
  };
  return (
    <div className={`page-stack noc-page configurable-noc snapshot-${health} density-${preferences.density}`}>
      <div className="page-heading noc-heading">
        <div>
          <h1>{t("viewer")}</h1>
        </div>
        <div className="noc-heading-actions">
          <button className="button" onClick={() => setCustomizing(true)}><LayoutDashboard />{t("customizeControlRoom")}</button>
          <button
            className={`button ${alertSound ? "sound-active" : ""}`}
            onClick={() => {
              const enabled = !alertSound;
              setAlertSound(enabled);
              localStorage.setItem(
                "homeii-alert-sound",
                enabled ? "on" : "off",
              );
            }}
          >
            {alertSound ? <Volume2 /> : <VolumeX />}
            {t(alertSound ? "soundOn" : "soundOff")}
          </button>
          <div className="live-badge">
            <span className={health === "live" ? "live-dot" : "status-dot offline"} />
            {t(`health_${health}`)}
          </div>
        </div>
      </div>
      <section className={`control-board layout-${preferences.layout}`} aria-label={t("viewer")}>
<section className="panel control-category-panel">      <div className="noc-section-heading">
        <div>
          <h2>{t("categories")}</h2>
        </div>
      </div>
      <section className="category-grid">
        {categories.map((item) => (
          <button
            className={`category-card ${offlineDevices.some(device => device.critical && (device.category || "") === (item.category || "")) ? "category-critical" : ""} category-state-${item.offline ? "offline" : item.unstable ? "unstable" : item.online ? "online" : "unknown"} ${item.offline ? "has-alert" : ""} ${selected === item.category ? "selected" : ""}`}
            style={{ "--category-color": item.color || "#5da9ff" }}
            key={item.category}
            onClick={() =>
              setSelected(selected === item.category ? null : item.category)
            }
          >
            <div className="category-top">
              <span className="icon-box category-icon">
                <CategoryIcon name={item.icon} category={item.category || ""} size={40} />
              </span>
              <span className="availability-score">
                {percent(item.availability_24h)}
              </span>
            </div>
            <h2>{item.category || t("uncategorized")}</h2>
            <strong className="category-count">
              {item.total ?? item.count ?? 0}
            </strong>
            <div className="category-tags">
              <span className="category-ratio">
                <strong dir="ltr">{item.online || 0}/{item.total ?? item.count ?? 0}</strong> {t("online")}
              </span>
              {item.offline > 0 && (
                <span className="danger-tag">
                  {item.offline} {t("offline")}
                </span>
              )}
            </div>
            <AvailabilityStrip series={item.series} />
          </button>
        ))}
      </section>
{!categories.length && <Empty t={t}/>}</section>        <article className="panel noc-priority control-outages">
          <div className="panel-title">
            <div>
              <span className="eyebrow">{t("priorityQueue")}</span>
              <h2>{t("disconnectedDevices")}</h2>
            </div>
            <strong className="danger-text">{offlineDevices.length}</strong>
          </div>
          <div className="control-outage-groups">
            {offlineGroups.map(([category, categoryDevices]) => <section className="control-outage-group" key={category}>
              <div className="control-outage-group-title"><Boxes /><strong>{category}</strong><span>{categoryDevices.length}</span></div>
              <div className="control-outage-grid">
            {categoryDevices.map((device) => {
              const disconnectedAt = new Date(
                Number(device.offline_since || device.last_seen || 0) * 1000,
              );
              return (
                <article
                  className={`control-outage-card urgency-${device.urgency} ${device.critical ? "critical" : ""} ${device.ip === offlineDevices[0]?.ip ? "aura-priority-incident" : ""}`}
                  key={device.ip}
                >
                  <div className="urgency-rail" aria-label={`${t("urgencyLevel")} ${device.urgency}`} />
                  <div className="outage-copy">
                    <span className="aura-incident-state"><WifiOff />{t("offline")}{device.critical && <b>{t("critical")}</b>}</span>
                    <strong>
                      {device.display_name || device.name || device.ip}
                    </strong>
                    <small><bdi>{device.ip}</bdi>{device.critical ? ` · ${t("critical")}` : ""}</small>
                  </div>
                  <time className="outage-disconnected-at" dateTime={Number(device.offline_since || device.last_seen) > 0 ? disconnectedAt.toISOString() : undefined}>
                    <span>{t(device.offline_since ? "offlineFor" : "lastSeen")}</span>
                    <strong><TimeAgo timestamp={device.offline_since || device.last_seen} language={language}/></strong>
                  </time>
                </article>
              );
            })}
              </div>
            </section>)}
            {!offlineDevices.length && <Empty t={t} />}
          </div>

        </article>      </section>
      {preferences.showSummary && <section className="noc-command-grid">
        <article
          className={`noc-health-card state-${problemDevices.some(device => device.status === "offline") ? "offline" : problemDevices.some(device => device.status === "unstable") ? "unstable" : problemDevices.some(device => device.status === "unknown") ? "unknown" : "online"} ${problemDevices.some((device) => device.status === "offline") ? "danger" : "healthy"}`}
        >
          <div>
            <span className="eyebrow">{t("fleetHealth")}</span>
            <strong>{percent(overallAvailability)}</strong>
            <p>
              {devices.length} {t("monitored")} · {problemDevices.length}{" "}
              {t("attention")}
            </p>
          </div>
          <CircleGauge />
          <AvailabilityStrip series={data.viewer?.summary?.series} t={t} />
        </article>
        <article
          className={`noc-alert-card ${unacknowledged.length ? "urgent" : ""}`}
        >
          <div className="noc-alert-count">
            <Bell />
            <strong>{unacknowledged.length}</strong>
          </div>
          <div>
            <span className="eyebrow">{t("awaitingAction")}</span>
            <h2>
              {t(unacknowledged.length ? "operatorActionRequired" : "noIssues")}
            </h2>
            <p>
              {activeAlerts.length} {t("openAlerts")}
            </p>
          </div>
        </article>
      </section>}
      {preferences.showTrend && <section className="noc-live-grid">
        <article className="panel noc-trend">
          <div className="panel-title">
            <div>
              <span className="eyebrow">{t("last24h")}</span>
              <h2>{t("healthTimeline")}</h2>
            </div>
            <span className="score">{percent(overallAvailability)}</span>
          </div>
          <div className="chart-wrap">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={fleetSeries}>
                <defs>
                  <linearGradient id="nocHealth" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0" stopColor="#32e6a1" stopOpacity=".58" />
                    <stop offset="1" stopColor="#32e6a1" stopOpacity="0" />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="var(--chart-grid)" vertical={false} />
                <XAxis
                  dataKey="hour"
                  stroke="var(--chart-axis)"
                  tickLine={false}
                  minTickGap={28}
                />
                <YAxis domain={[0, 100]} hide />
                <Tooltip
                  contentStyle={{
                    background: "var(--chart-tooltip)",
                    border: "1px solid var(--line-strong)",
                    borderRadius: 14,
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="availability" name={t("availabilityEstimate")}
                  stroke="#32e6a1"
                  fill="url(#nocHealth)"
                  strokeWidth={3}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </article>

      </section>}
      {preferences.showJournal && <section className="panel noc-journal">
        <div className="panel-title">
          <div>
            <span className="eyebrow">{t("liveJournal")}</span>
            <h2>{t("operatorJournal")}</h2>
          </div>
          <span>
            {unacknowledged.length} {t("unacknowledged")}
          </span>
        </div>
        <div className="noc-journal-grid">
          {activeAlerts.slice(0, 6).map((alert) => (
            <article
              className={`noc-journal-item severity-${alert.severity} ${alert.acknowledged_at ? "acknowledged" : ""}`}
              key={alert.id}
            >
              <i />
              <div>
                <span>{t(alert.severity)}</span>
                <strong>{alert.title || alert.ip}</strong>
                <p>{alert.message}</p>
                <small>
                  <TimeAgo timestamp={alert.created_at} language={language} /> ·{" "}
                  {alert.ip}
                </small>
              </div>
              {canManageAlerts && !alert.acknowledged_at && (
                <button
                  className="button"
                  onClick={() => acknowledgeAlert(alert.id)}
                >
                  {t("acknowledge")}
                </button>
              )}
            </article>
          ))}
          {!activeAlerts.length &&
            (data.events || []).slice(0, 4).map((event, index) => (
              <article
                className={`noc-journal-item severity-${event.level}`}
                key={event.id || index}
              >
                <i />
                <div>
                  <span>{event.event_type}</span>
                  <strong>{event.message}</strong>
                  <small>
                    <TimeAgo timestamp={event.ts} language={language} />
                  </small>
                </div>
              </article>
            ))}
        </div>
      </section>}
      {selected !== null && (
        <div className="modal-backdrop" onMouseDown={event => { if (event.target === event.currentTarget) setSelected(null); }}>
        <section role="dialog" aria-modal="true" aria-label={selected || t("uncategorized")} className="panel category-detail">
          <div className="panel-title">
            <div>
              <span className="eyebrow">{t("deviceHealth")}</span>
              <h2>{selected || t("uncategorized")}</h2>
              <small>
                {t("lastCheck")}:{" "}
                <TimeAgo
                  timestamp={categoryCheck?.finished_at || lastCategoryCheck}
                  language={language}
                />
              </small>
            </div>
            <div className="category-actions">
              <button
                className="button"
                disabled={categoryCheck?.running || !selected}
                onClick={checkCategory}
              >
                <Radar className={categoryCheck?.running ? "spin" : ""} />
                {categoryCheck?.running
                  ? t("checkingCategory")
                  : t("checkCategory")}
              </button>
              <button className="icon-button" onClick={() => setSelected(null)}>
                <X size={17} />
              </button>
            </div>
          </div>
          {categoryCheck && !categoryCheck.running && (
            <div className="category-check-result">
              <CheckCircle2 />
              <strong>
                {categoryCheck.online || 0} {t("online")}
              </strong>
              <span>
                {categoryCheck.offline || 0} {t("offline")}
              </span>
            </div>
          )}
          <div className="category-insights">
            <article className="category-health-chart">
              <div>
                <span>{t("healthScore")}</span>
                <strong>{percent(selectedCategory?.availability_24h)}</strong>
              </div>
              <div className="chart-wrap">
                <ResponsiveContainer>
                  <AreaChart data={categoryTrend}>
                    <defs>
                      <linearGradient
                        id="categoryHealth"
                        x1="0"
                        y1="0"
                        x2="0"
                        y2="1"
                      >
                        <stop offset="0" stopColor="#35d49a" stopOpacity=".5" />
                        <stop offset="1" stopColor="#35d49a" stopOpacity="0" />
                      </linearGradient>
                    </defs>
                    <CartesianGrid
                      stroke="var(--chart-grid)"
                      vertical={false}
                    />
                    <XAxis
                      dataKey="hour"
                      stroke="var(--chart-axis)"
                      tickLine={false}
                    />
                    <YAxis domain={[0, 100]} hide />
                    <Tooltip
                      contentStyle={{
                        background: "var(--chart-tooltip)",
                        border: "1px solid var(--line-strong)",
                        borderRadius: 14,
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="availability" name={t("availabilityEstimate")}
                      stroke="#35d49a"
                      strokeWidth={3}
                      fill="url(#categoryHealth)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </article>
            <article className="category-ranking">
              <div className="panel-title">
                <h3>{t("mostDisconnected")}</h3>
                <WifiOff />
              </div>
              {categoryRanking.map((device, index) => (
                <div key={device.ip}>
                  <b>{index + 1}</b>
                  <span>
                    <strong>
                      {device.display_name || device.name || device.ip}
                    </strong>
                    <small>{device.ip}</small>
                  </span>
                  <em>
                    {device.disconnects} {t("disconnects")}
                  </em>
                </div>
              ))}
              {!categoryRanking.length && <Empty t={t} />}
            </article>
          </div>
          <div className="noc-device-grid">
            {selectedDevices.map((device) => (
              <article
                className={`noc-device state-${device.status}`}
                key={device.ip}
              >
                <div>
                  <StatusDot status={device.status} />
                  <strong>
                    {device.display_name || device.name || device.ip}
                  </strong>
                </div>
                <small>
                  {device.ip} · {device.vendor || "—"} · {t("lastCheck")}{" "}
                  <TimeAgo
                    timestamp={device.updated_at || device.last_seen}
                    language={language}
                  />
                </small>
                <AvailabilityStrip series={device.availability_series} />
              </article>
            ))}
          </div>
        </section>
        </div>
      )}
      {customizing && <div className="modal-backdrop" onMouseDown={event => { if (event.target === event.currentTarget) setCustomizing(false); }}>
        <section className="modal-card control-customizer" role="dialog" aria-modal="true" aria-label={t("customizeControlRoom")}>
          <div className="section-heading"><h2>{t("customizeControlRoom")}</h2><button className="icon-button" aria-label={t("close")} onClick={() => setCustomizing(false)}><X /></button></div>
          <p>{t("controlPreferencesHelp")}</p>
          <div className="detail-grid">
            <label>{t("controlLayout")}<select value={preferences.layout} onChange={event => updatePreferences({ layout: event.target.value })}>
              <option value="split">{t("controlSplit")}</option><option value="outages-first">{t("controlOutagesFirst")}</option><option value="stacked">{t("controlStacked")}</option>
            </select></label>
            <label>{t("controlDensity")}<select value={preferences.density} onChange={event => updatePreferences({ density: event.target.value })}>
              <option value="compact">{t("compactDisplay")}</option><option value="comfortable">{t("controlComfortable")}</option>
            </select></label>
          </div>
          <fieldset><legend>{t("controlExtraWidgets")}</legend>
            {[["showSummary", "fleetHealth"], ["showTrend", "healthTimeline"], ["showJournal", "operatorJournal"]].map(([key, label]) => <label key={key}><input type="checkbox" checked={Boolean(preferences[key])} onChange={event => updatePreferences({ [key]: event.target.checked })}/>{t(label)}</label>)}
          </fieldset>
          <fieldset><legend>{t("categories")}</legend>
            {allCategories.map(item => <label key={item.category}><input type="checkbox" checked={!hiddenCategories.includes(item.category)} onChange={event => updatePreferences({ hiddenCategories: event.target.checked ? hiddenCategories.filter(name => name !== item.category) : [...hiddenCategories, item.category] })}/>{item.category || t("uncategorized")}</label>)}
          </fieldset>
          <div className="modal-actions"><button className="button" onClick={() => updatePreferences(defaults)}>{t("controlReset")}</button><button className="button primary" onClick={() => setCustomizing(false)}>{t("close")}</button></div>
        </section>
      </div>}
    </div>
  );
}

function Devices({
  data,
  t,
  language,
  refresh,
  role,
  setRoute,
  initialFilter = "",
}) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("all");
  const [editing, setEditing] = useState(null);
  const [pingState, setPingState] = useState("idle");
  const [notice, setNotice] = useState("");
  const [visibleCount, setVisibleCount] = useState(48);
  const [viewMode, setViewMode] = useState(
    data.settings?.default_view === "grid" ? "grid" : "table",
  );
  const [sortBy, setSortBy] = useState("priority");
  const [manualDevice, setManualDevice] = useState(null);
  const [manualBusy, setManualBusy] = useState(false);
  const manualIpRef = useRef(null);
  const manualSubmitRef = useRef(false);
  const [manualResult, setManualResult] = useState(null);
  useEffect(() => { if (manualDevice && !manualBusy) manualIpRef.current?.focus(); }, [manualBusy, Boolean(manualDevice)]);
  const [manualError, setManualError] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [cloneDevice, setCloneDevice] = useState(null);
  const [newTagDraft, setNewTagDraft] = useState({ name: "", color: "#5da9ff" });
  const [newCategoryDraft, setNewCategoryDraft] = useState({ name: "", color: "#5da9ff" });
  useEffect(() => {
    if (!initialFilter) return;
    if (initialFilter.startsWith("category:")) {
      setCategoryFilter(decodeURIComponent(initialFilter.slice(9)) || "__uncategorized__");
      setFilter("all");
      return;
    }
    const selected = (data.devices || []).find((device) => device.ip === decodeURIComponent(initialFilter));
    if (selected) setEditing(selected);
    else setFilter(initialFilter);
  }, [initialFilter, data.devices]);
  useEffect(() => setVisibleCount(48), [search, filter, categoryFilter]);
  const devices = useMemo(
    () =>
      (data.devices || [])
        .filter((device) => {
          const text =
            `${device.display_name} ${device.name} ${device.ip} ${device.vendor} ${device.category} ${device.mac}`.toLowerCase();
          const matchesFilter =
            filter === "all" ||
            (filter === "recent"
              ? Number(device.first_seen || 0) >=
                Date.now() / 1000 - 7 * 86400
              : filter === "quarantined"
                ? device.quarantined
                : filter === "critical"
                  ? device.critical
                  : filter === "pinned"
                    ? device.pinned
                    : device.status === filter);
          return (
            (!search || text.includes(search.toLowerCase())) && matchesFilter && (!categoryFilter || (categoryFilter === "__uncategorized__" ? !device.category : device.category === categoryFilter))
          );
        })
        .sort((left, right) => {
          if (sortBy === "name")
            return (left.display_name || left.name || left.ip).localeCompare(
              right.display_name || right.name || right.ip,
            );
          if (sortBy === "ip")
            return left.ip.localeCompare(right.ip, undefined, {
              numeric: true,
            });
          if (sortBy === "lastSeen")
            return Number(right.last_seen || 0) - Number(left.last_seen || 0);
          const rank = { offline: 0, unstable: 1, new: 2, online: 3 };
          return (
            (rank[left.status] ?? 4) - (rank[right.status] ?? 4) ||
            Number(Boolean(right.critical)) - Number(Boolean(left.critical))
          );
        }),
    [data.devices, search, filter, sortBy, categoryFilter],
  );
  const action = async (path) => {
    await api(path);
    await refresh();
    setNotice(t("actionCompleted"));
    setTimeout(() => setNotice(""), 2500);
  };
  const saveDevice = async () => {
    await query("/update", {
      ip: editing.ip,
      name: editing.display_name || editing.name || "",
      category: editing.category || "",
      tags: editing.tags_text ?? (editing.tags || []).join(","),
      assigned_network: editing.assigned_network || "",
      scan_profile: editing.scan_profile || "normal",
      device_profile: editing.device_profile || "generic",
      maintenance: editing.maintenance ? 1 : 0,
      mute_alerts: editing.mute_alerts ? 1 : 0,
      pinned: editing.pinned ? 1 : 0,
      critical: editing.critical ? 1 : 0,
      notes: editing.notes || "",
    });
    await refresh();
    setEditing(null);
    setNotice(t("deviceSaved"));
    setTimeout(() => setNotice(""), 2500);
  };
  const selectedEditingTags = editing
    ? editing.tags_text !== undefined
      ? editing.tags_text.split(",").map((tag) => tag.trim()).filter(Boolean)
      : Array.isArray(editing.tags)
        ? editing.tags.map((tag) => (typeof tag === "string" ? tag : tag.name)).filter(Boolean)
        : []
    : [];
  const toggleEditingTag = (name) => {
    const next = selectedEditingTags.includes(name)
      ? selectedEditingTags.filter((tag) => tag !== name)
      : [...selectedEditingTags, name];
    setEditing({ ...editing, tags: next, tags_text: next.join(",") });
  };
  const createEditingTag = async () => {
    const name = newTagDraft.name.trim();
    if (!name) return;
    await api("/labels", {
      method: "POST",
      body: JSON.stringify({
        kind: "tag",
        name,
        color: newTagDraft.color,
        icon: "tag",
      }),
    });
    const next = [...new Set([...selectedEditingTags, name])];
    setEditing({ ...editing, tags: next, tags_text: next.join(",") });
    setNewTagDraft({ name: "", color: "#5da9ff" });
    await refresh();
  };
  const createEditingCategory = async () => {
    const name = newCategoryDraft.name.trim();
    if (!name) return;
    await api("/labels", {
      method: "POST",
      body: JSON.stringify({ kind: "category", name, color: newCategoryDraft.color, icon: "boxes" }),
    });
    setEditing({ ...editing, category: name });
    setNewCategoryDraft({ name: "", color: "#5da9ff" });
    await refresh();
  };
  const pingDevice = async () => {
    setPingState("running");
    try {
      const response = await api(`/ping_now/${encodeURIComponent(editing.ip)}`);
      setPingState(
        response.status === "online" || response.ok ? "success" : "failed",
      );
      setEditing((current) =>
        current
          ? {
              ...current,
              status: response.status || current.status,
              updated_at: response.checked_at || current.updated_at,
              last_seen: response.ok
                ? response.checked_at || current.last_seen
                : current.last_seen,
            }
          : current,
      );
    } catch {
      setPingState("failed");
    }
  };
  const addManualDevice = async () => {
    if (manualSubmitRef.current) return;
    manualSubmitRef.current = true;
    setManualBusy(true);
    setManualResult(null);
    setManualError("");
    try {
      const result = await api("/add_manual", {
        method: "POST",
        body: JSON.stringify(manualDevice),
      });
      setManualResult({ ip: result.device?.ip || manualDevice.ip, name: manualDevice.name, category: manualDevice.category, status: result.device?.status });
      setManualDevice({ ip: "", name: "", category: "", notes: "" });
      setNotice(result.device?.status === "offline" ? t("manualDeviceOffline") : t("manualDeviceAdded"));
      void refresh();
    } catch (error) {
      setManualError(t(error.message) === error.message ? t("manualDeviceFailed") + " · " + error.message : t(error.message));
    } finally {
      manualSubmitRef.current = false;
      setManualBusy(false);
    }
  };
  const saveClone = async () => {
    await api(`/devices/${encodeURIComponent(cloneDevice.source_ip)}/clone`, {
      method: "POST",
      body: JSON.stringify({ ip: cloneDevice.ip, name: cloneDevice.name }),
    });
    await refresh();
    setCloneDevice(null);
    setEditing(null);
    setNotice(t("deviceCloned"));
    setTimeout(() => setNotice(""), 2500);
  };
  const editingTrend = (editing?.availability_series || []).map(
    (point, index) => ({
      hour: `${String(index).padStart(2, "0")}:00`,
      availability: point.inferred ? null : Number(point.availability_pct || 0),
      disconnects: Number(point.offline_events || 0),
    }),
  );
  const editingDisconnects = editingTrend.reduce(
    (sum, point) => sum + point.disconnects,
    0,
  );
  const editingAvailability = editing?.availability_history_samples > 0 ? editing.availability_24h : null;
  return (
    <div className="page-stack devices-page">
      <div className="page-heading">
        <div>
          <h1>{t("devices")}</h1>
          <p>
            {devices.length} {t("of")} {data.devices?.length || 0}
          </p>
        </div>
        <div className="page-actions">
          {role === "admin" && (
            <button
              className="button primary"
              onClick={() =>
                (setManualError(""), setManualResult(null), setManualDevice({ ip: "", name: "", category: "", notes: "" }))
              }
            >
              <Plus />
              {t("addDevice")}
            </button>
          )}
        </div>
      </div>
      {notice && (
        <div className="success-banner">
          <CheckCircle2 />
          {notice}
        </div>
      )}
      <section className="toolbar panel device-toolbar">
        <div className="search-box">
          <Search size={18} />
          <input
            aria-label={t("searchDevices")}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t("search")}
          />
          {search && (
            <button className="clear-search" onClick={() => setSearch("")}>
              <X size={15} />
            </button>
          )}
        </div>
        <div className="inventory-controls">
          <label>{t("category")}<select value={categoryFilter} onChange={event => setCategoryFilter(event.target.value)}>
            <option value="">{t("allCategories")}</option>
            <option value="__uncategorized__">{t("uncategorized")}</option>
            {[...new Set((data.devices || []).map(device => device.category).filter(Boolean))].sort().map(category => <option key={category} value={category}>{category}</option>)}
          </select></label>
          <label>
            <ArrowUpDown size={16} />
            <select aria-label={t("sortPriority")} value={sortBy} onChange={(e) => setSortBy(e.target.value)}>
              <option value="priority">{t("sortPriority")}</option>
              <option value="name">{t("sortName")}</option>
              <option value="ip">IP</option>
              <option value="lastSeen">{t("lastSeen")}</option>
            </select>
          </label>
          <div className="view-switch">
            <button
              className={viewMode === "grid" ? "active" : ""}
              onClick={() => setViewMode("grid")}
              title={t("grid")}
            >
              <Grid2X2 />
            </button>
            <button
              className={viewMode === "table" ? "active" : ""}
              onClick={() => setViewMode("table")}
              title={t("table")}
            >
              <TableProperties />
            </button>
          </div>
        </div>
        <div className="filter-pills">
          {["all", "online", "offline", "unstable"].map(item => <button className={filter === item ? "active" : ""} onClick={() => setFilter(item)} key={item}>{t(item)}</button>)}
          <details className="aura-extra-filters"><summary>{t("moreFilters")}{!["all", "online", "offline", "unstable"].includes(filter) && <b>{t(filter)}</b>}<ChevronDown /></summary><div>{["new", "recent", "critical", "pinned", "quarantined"].map(item => <button key={item} className={filter === item ? "active" : ""} onClick={event => { setFilter(item); event.currentTarget.closest("details").open = false; }}>{t(item)}</button>)}</div></details>
        </div>
      </section>
      {viewMode === "grid" ? (
        <section className="device-grid inventory-grid">
          {devices.slice(0, visibleCount).map((device) => {
            const health = device.availability_history_samples > 0 ? device.availability_24h : null;
            return (
              <article
                className={`device-card premium-device-card state-${device.status} ${device.critical ? "critical" : ""} ${deviceMonitoringKey(device) === "monitorPaused" ? "state-paused" : ""}`}
                key={device.ip}
                onClick={() => {
                  setEditing({ ...device });
                  setPingState("idle");
                }}
              >
                <div className="device-accent" />
                <div className="device-card-head">
                  <div className="live-state">
                    <StatusDot status={device.status} />
                    <span>{t(device.status)}</span>
                  </div>
                  <div className="device-flags">
                    {device.critical && (
                      <span className="flag critical">
                        <ShieldAlert /> {t("critical")}
                      </span>
                    )}
                    {device.pinned && (
                      <span className="flag">
                        <Pin /> {t("pinned")}
                      </span>
                    )}
                    <button
                      className="icon-button"
                      aria-label={`${t("edit")} ${device.display_name || device.name || device.ip}`}
                      onClick={(event) => {
                        event.stopPropagation();
                        setEditing({ ...device });
                        setPingState("idle");
                      }}
                    >
                      <Settings size={17} />
                    </button>
                  </div>
                </div>
                <div className="device-identity">
                  <div className={`device-glyph ${device.status}`}>
                    <Server />
                  </div>
                  <div>
                    <h2>{device.display_name || device.name || device.ip}</h2>
                    <p>{device.vendor || t("unavailable")}</p>
                    <code>{device.ip}</code>
                  </div>
                  <div
                    className={`health-score score-${device.status}`}
                    title={t("healthScore")}
                  >
                    <strong>
                      {percent(health)}
                    </strong>
                  </div>
                </div>
                <div className="device-facts">
                  <span>
                    <Boxes />
                    {device.category || t("uncategorized")}
                  </span>
                  <span>
                    <Network />
                    {device.assigned_network || "—"}
                  </span>
                  <span>
                    <Clock3 />
                    <TimeAgo timestamp={device.last_seen} language={language} />
                  </span>
                  <span>
                    <Radar />
                    {t(deviceMonitoringKey(device))}
                  </span>
                </div>
                <div className="device-availability">
                  <div>
                    <span>24H</span>
                    <small>
                      {`${t("availabilityEstimate")} · ${percent(health)}`}
                    </small>
                  </div>
                  <AvailabilityStrip
                    series={device.availability_series}
                    status={device.status}
                    t={t}
                  />
                </div>
              </article>
            );
          })}
          {!devices.length && <Empty t={t} />}
        </section>
      ) : (
        <section className="device-table-wrap panel">
          <table className="device-table">
            <thead>
              <tr>
                <th>{t("status")}</th>
                <th>{t("name")}</th>
                <th>IP</th>
                <th>{t("category")}</th>
                <th>{t("monitoring")}</th>
                <th>{t("lastSeen")}</th>
                <th>{t("actions")}</th>
              </tr>
            </thead>
            <tbody>
              {devices.slice(0, visibleCount).map((device) => (
                <tr key={device.ip} className={`state-${device.status}`}>
                  <td>
                    <span className="table-status">
                      <StatusDot status={device.status} />
                      {t(device.status)}
                    </span>
                  </td>
                  <td>
                    <button className="aura-device-name" onClick={() => { setEditing({ ...device }); setPingState("idle"); }}>
                      {device.display_name || device.name || device.ip}
                    </button>
                    <small className="aura-device-meta"><bdi>{device.ip}</bdi> · {t(deviceMonitoringKey(device))}</small>
                  </td>
                  <td>
                    <code>{device.ip}</code>
                  </td>
                  <td>{device.category || "—"}</td>
                  <td><span className="aura-monitor-mode">{t(deviceMonitoringKey(device))}</span></td>
                  <td>
                    <TimeAgo timestamp={device.last_seen} language={language} />
                  </td>
                  <td>
                    <button
                      className="icon-button"
                      aria-label={`${t("edit")} ${device.display_name || device.name || device.ip}`}
                      onClick={() => {
                        setEditing({ ...device });
                        setPingState("idle");
                      }}
                    >
                      <Settings size={17} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!devices.length && <Empty t={t} />}
        </section>
      )}
      {devices.length > visibleCount && (
        <button
          className="button load-more"
          onClick={() => setVisibleCount((count) => count + 48)}
        >
          {t("showMore")} · {devices.length - visibleCount}
        </button>
      )}
      {manualDevice && (
        <div
          className="modal-backdrop"
          onMouseDown={(e) =>
            e.target === e.currentTarget && !manualBusy && setManualDevice(null)
          }
        >
          <form className="modal-card manual-device-modal" role="dialog" aria-modal="true" aria-label={t("addDevice")} onSubmit={event => { event.preventDefault(); addManualDevice(); }}>
            <button type="button"
              className="modal-close"
              onClick={() => !manualBusy && setManualDevice(null)}
            >
              <X />
            </button>
            <h1>{t("addDevice")}</h1>
            <p className="modal-intro">{t("rapidAddHelp")}</p>
            {manualResult && <div className={`rapid-add-result state-${manualResult.status}`} role="status"><CheckCircle2 /><div><strong>{manualResult.name || manualResult.ip} · <bdi>{manualResult.ip}</bdi></strong><p>{t(manualResult.status === "online" ? "rapidAddOnline" : "rapidAddOffline")} · {manualResult.category || t("autoDetect")}</p></div></div>}
            <fieldset disabled={manualBusy} className="detail-grid manual-fields">
              <label>
                {t("ip")}
                <input
                  ref={manualIpRef}
                  required
                  dir="ltr"
                  autoFocus
                  value={manualDevice.ip}
                  onChange={(e) =>
                    setManualDevice({ ...manualDevice, ip: e.target.value })
                  }
                  placeholder="192.168.1.50"
                />
              </label>
              <label>
                {t("name")}
                <input
                  value={manualDevice.name}
                  onChange={(e) =>
                    setManualDevice({ ...manualDevice, name: e.target.value })
                  }
                />
              </label>
              <label>
                {t("category")}
                <input list="manual-categories"
                  value={manualDevice.category}
                  onChange={(e) =>
                    setManualDevice({
                      ...manualDevice,
                      category: e.target.value,
                    })
                  }
                  placeholder={t("categoryOrCreate")}
                />
                <datalist id="manual-categories">
                  {[...new Set([...(data.labels?.categories || []).map(item => item.name), ...(data.devices || []).map(device => device.category).filter(Boolean)])].map(name => <option key={name} value={name}/>)}
                </datalist>
              </label>
              <label>
                {t("notes")}
                <input
                  value={manualDevice.notes}
                  onChange={(e) =>
                    setManualDevice({ ...manualDevice, notes: e.target.value })
                  }
                />
              </label>
            </fieldset>
            {manualError && <p className="error-banner" role="alert">{manualError}</p>}
            <div className="modal-actions">
              <button type="button" className="button" onClick={() => !manualBusy && setManualDevice(null)}>
                {t("cancel")}
              </button>
              <button
                className="button primary"
                type="submit"
                disabled={manualBusy || !manualDevice.ip.trim()}
              >
                <Plus />
                {manualBusy ? t("checkingDevice") : t("addAndMonitor")}
              </button>
            </div>
          </form>
        </div>
      )}
      {cloneDevice && (
        <div
          className="modal-backdrop"
          onMouseDown={(e) =>
            e.target === e.currentTarget && setCloneDevice(null)
          }
        >
          <div className="modal-card manual-device-modal">
            <button
              className="modal-close"
              onClick={() => setCloneDevice(null)}
            >
              <X />
            </button>
            <span className="eyebrow">{t("cloneDevice")}</span>
            <h1>{cloneDevice.source_name}</h1>
            <p className="modal-intro">{t("cloneDeviceHelp")}</p>
            <div className="detail-grid">
              <label>
                {t("newIp")}
                <input
                  autoFocus
                  value={cloneDevice.ip}
                  onChange={(e) =>
                    setCloneDevice({ ...cloneDevice, ip: e.target.value })
                  }
                  placeholder="192.168.1.51"
                />
              </label>
              <label>
                {t("newName")}
                <input
                  value={cloneDevice.name}
                  onChange={(e) =>
                    setCloneDevice({ ...cloneDevice, name: e.target.value })
                  }
                />
              </label>
            </div>
            <div className="modal-actions">
              <button className="button" onClick={() => setCloneDevice(null)}>
                {t("cancel")}
              </button>
              <button
                className="button primary"
                disabled={!cloneDevice.ip.trim()}
                onClick={saveClone}
              >
                <Copy />
                {t("cloneAndMonitor")}
              </button>
            </div>
          </div>
        </div>
      )}
      {editing && (
        <div
          className="modal-backdrop"
          onMouseDown={(e) => e.target === e.currentTarget && setEditing(null)}
        >
          <div className={`modal-card device-editor state-${editing.status || "unknown"}`}>
            <button className="modal-close" onClick={() => setEditing(null)}>
              <X />
            </button>
            <section className="device-editor-hero">
              <div className={`device-editor-icon state-${editing.status || "unknown"}`}>
                <Server />
              </div>
              <div className="device-editor-title">
                <span className="eyebrow">{t("deviceControl")} · {editing.ip}</span>
                <h1>{editing.display_name || editing.name || editing.ip}</h1>
                <p>{editing.vendor || t("unavailable")} · {editing.mac || "—"}</p>
              </div>
              <div className={`device-editor-status state-${editing.status || "unknown"}`}>
                <StatusDot status={editing.status} />
                <strong>{t(editing.status || "unavailable")}</strong>
              </div>
            </section>
            <section className="device-insight-strip device-editor-metrics">
              <div>
                <span>{t("healthScore")}</span>
                <strong>{percent(editingAvailability)}</strong>
              </div>
              <div>
                <span>{t("disconnects")}</span>
                <strong>{editingDisconnects}</strong>
              </div>
              <div>
                <span>{t("lastCheck")}</span>
                <strong>
                  <TimeAgo
                    timestamp={editing.updated_at || editing.last_seen}
                    language={language}
                  />
                </strong>
              </div>
              <div className="device-mini-chart">
                <ResponsiveContainer>
                  <AreaChart data={editingTrend}>
                    <Area
                      type="monotone"
                      dataKey="availability" name={t("availabilityEstimate")}
                      stroke="#35d49a"
                      strokeWidth={2}
                      fill="#35d49a18"
                    />
                    <YAxis domain={[0, 100]} hide />
                    <Tooltip
                      contentStyle={{
                        background: "var(--chart-tooltip)",
                        border: "1px solid var(--line-strong)",
                        borderRadius: 12,
                      }}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </section>
            <div className="device-editor-body">
              <section className="device-editor-section">
                <div className="device-editor-section-title">
                  <div><Pencil /><strong>{t("deviceControl")}</strong></div>
                  <small>{editing.ip} · {editing.assigned_network || "—"}</small>
                </div>
                <div className="detail-grid">
                  <label>
                    {t("name")}
                    <input
                      value={editing.display_name || editing.name || ""}
                      onChange={(e) => setEditing({ ...editing, display_name: e.target.value, name: e.target.value })}
                    />
                  </label>
                  <label>
                    {t("category")}
                    <select value={editing.category || ""} onChange={(e) => setEditing({ ...editing, category: e.target.value })}>
                      <option value="">{t("uncategorized")}</option>
                      {(data.labels?.categories || []).map((item) => (
                        <option key={item.name} value={item.name}>{item.name}</option>
                      ))}
                    </select>
                  </label>
                  <div className="device-new-tag device-new-category">
                    <input value={newCategoryDraft.name} onChange={(e) => setNewCategoryDraft({ ...newCategoryDraft, name: e.target.value })} placeholder={t("newCategory")} />
                    <input type="color" value={newCategoryDraft.color} onChange={(e) => setNewCategoryDraft({ ...newCategoryDraft, color: e.target.value })} aria-label={t("color")} />
                    <button type="button" className="button" disabled={!newCategoryDraft.name.trim()} onClick={createEditingCategory}><Plus />{t("add")}</button>
                  </div>
                  <label>
                    {t("network")}
                    <select value={editing.assigned_network || ""} onChange={(e) => setEditing({ ...editing, assigned_network: e.target.value })}>
                      <option value="">—</option>
                      {(data.settingsPayload?.networks || data.status?.networks || []).map((network) => (
                        <option value={network} key={network}>{network}</option>
                      ))}
                    </select>
                  </label>
                  <label>
                    {t("scanProfile")}
                    <select value={editing.scan_profile || "normal"} onChange={(e) => setEditing({ ...editing, scan_profile: e.target.value })}>
                      <option value="slow">{t("slow")}</option>
                      <option value="normal">{t("normal")}</option>
                      <option value="fast">{t("fast")}</option>
                    </select>
                  </label>
                  <label>
                    {t("deviceProfile")}
                    <select value={editing.device_profile || "generic"} onChange={(e) => setEditing({ ...editing, device_profile: e.target.value })}>
                      <option value="generic">{t("generic")}</option>
                      <option value="iot">IoT</option>
                      <option value="mobile">{t("mobile")}</option>
                      <option value="infrastructure">{t("infrastructure")}</option>
                    </select>
                  </label>
                </div>
              </section>
              <section className="device-editor-section device-editor-labels">
                <div className="device-editor-section-title">
                  <div><Tag /><strong>{t("tags")}</strong></div>
                  <small>{selectedEditingTags.length}</small>
                </div>
                <div className="device-tag-library">
                  {(data.labels?.tags || []).map((item) => (
                    <button
                      type="button"
                      key={item.name}
                      className={selectedEditingTags.includes(item.name) ? "selected" : ""}
                      style={{ "--tag-color": item.color || "#5da9ff" }}
                      onClick={() => toggleEditingTag(item.name)}
                    >
                      <i /> {item.name}
                    </button>
                  ))}
                  {!data.labels?.tags?.length && <span className="device-tags-empty">{t("noData")}</span>}
                </div>
                <div className="device-new-tag">
                  <input
                    value={newTagDraft.name}
                    onChange={(e) => setNewTagDraft({ ...newTagDraft, name: e.target.value })}
                    placeholder={t("newLabel")}
                  />
                  <input
                    type="color"
                    value={newTagDraft.color}
                    onChange={(e) => setNewTagDraft({ ...newTagDraft, color: e.target.value })}
                    aria-label={t("color")}
                  />
                  <button type="button" className="button" disabled={!newTagDraft.name.trim()} onClick={createEditingTag}>
                    <Plus /> {t("add")}
                  </button>
                </div>
              </section>
            </div>
            <div className="editor-toggles device-editor-flags">
              {[
                ["critical", "critical"],
                ["pinned", "pinned"],
                ["maintenance", "maintenance"],
                ["mute_alerts", "muteAlerts"],
              ].map(([field, label]) => (
                <button
                  type="button"
                  className={editing[field] ? "active" : ""}
                  onClick={() =>
                    setEditing({ ...editing, [field]: !editing[field] })
                  }
                  key={field}
                >
                  <span />
                  <strong>{t(label)}</strong>
                </button>
              ))}
            </div>
            <label className="notes-field">
              {t("notes")}
              <textarea
                value={editing.notes || ""}
                onChange={(e) =>
                  setEditing({ ...editing, notes: e.target.value })
                }
              />
            </label>
            {pingState !== "idle" && (
              <div className={`ping-feedback ${pingState}`}>
                {pingState === "running" ? (
                  <RefreshCw className="spin" />
                ) : pingState === "success" ? (
                  <CheckCircle2 />
                ) : (
                  <AlertTriangle />
                )}
                <strong>
                  {t(
                    pingState === "running"
                      ? "pingRunning"
                      : pingState === "success"
                        ? "pingSuccess"
                        : "pingFailed",
                  )}
                </strong>
              </div>
            )}
            <div className="modal-actions">
              <details className="action-menu">
                <summary className="button icon-only" title={t("moreActions")}>
                  <MoreHorizontal />
                </summary>
                <div className="action-menu-popover">
                  <button onClick={() => setCloneDevice({ source_ip: editing.ip, source_name: editing.display_name || editing.name || editing.ip, ip: "", name: `${editing.display_name || editing.name || editing.ip} copy` })}>
                    <Copy /> {t("cloneDevice")}
                  </button>
                  <button onClick={() => { setEditing(null); setRoute(`tools/${editing.ip}`); }}>
                    <Wrench /> {t("advancedChecks")}
                  </button>
                  <button className="danger" onClick={() => action(`/${editing.quarantined ? "restore" : "remove"}/${encodeURIComponent(editing.ip)}`).then(() => setEditing(null))}>
                    <Trash2 /> {t(editing.quarantined ? "restore" : "quarantine")}
                  </button>
                </div>
              </details>
              <button
                className={`button ping-button ${pingState}`}
                onClick={pingDevice}
              >
                <Radar /> {t("run")}
              </button>
              <button className="button" onClick={() => setEditing(null)}>
                {t("close")}
              </button>
              <button className="button primary" onClick={saveDevice}>
                {t("saveChanges")}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function Alerts({ data, t, language, refresh, alertSound, setAlertSound, currentUser }) {
  const canManage = currentUser?.role === "admin" || currentUser?.can_manage_alerts;
  const [actionError, setActionError] = useState("");
  const [actionBusy, setActionBusy] = useState(false);
  const alertAction = async (path, options) => {
    if (actionBusy) return;
    setActionBusy(true); setActionError("");
    try { await api(path, options); await refresh(); }
    catch (error) { setActionError(error.message); }
    finally { setActionBusy(false); }
  };
  const alerts = data.alerts || [];
  const [filter, setFilter] = useState("open");
  const visible = alerts.filter(
    (alert) =>
      filter === "all" || alert.status === filter || alert.severity === filter,
  );
  const deviceNames = Object.fromEntries(
    (data.devices || []).map((device) => [
      device.ip,
      device.display_name || device.name || device.ip,
    ]),
  );
  const summary = [
    [
      "critical",
      alerts.filter((a) => a.status === "open" && a.severity === "critical")
        .length,
    ],
    [
      "high",
      alerts.filter((a) => a.status === "open" && a.severity === "high").length,
    ],
    [
      "unacknowledged",
      alerts.filter((a) => a.status === "open" && !a.acknowledged_at).length,
    ],
    ["resolved", alerts.filter((a) => a.status === "resolved").length],
  ];
  return (
    <div className="page-stack">
      <div className="page-heading">
        <div>
          <span className="eyebrow">{t("incidentCenter")}</span>
          <h1>{t("alerts")}</h1>
          <p>
            {alerts.filter((a) => a.status === "open").length} {t("openAlerts")}
          </p>
        </div>
        <button
          className={`button ${alertSound ? "sound-active" : ""}`}
          onClick={() => {
            const enabled = !alertSound;
            setAlertSound(enabled);
            localStorage.setItem("homeii-alert-sound", enabled ? "on" : "off");
          }}
        >
          {alertSound ? <Volume2 /> : <VolumeX />}
          {t(alertSound ? "soundOn" : "soundOff")}
        </button>
      </div>
      <section className="incident-summary">
        {summary.map(([key, value]) => (
          <button
            className={`incident-kpi ${key}`}
            key={key}
            onClick={() => setFilter(key === "unacknowledged" ? "open" : key)}
          >
            <span className="incident-symbol">
              {key === "critical" ? (
                <ShieldAlert />
              ) : key === "high" ? (
                <AlertTriangle />
              ) : key === "unacknowledged" ? (
                <Bell />
              ) : (
                <CheckCircle2 />
              )}
            </span>
            <div>
              <small>{t(key)}</small>
              <strong>{value}</strong>
            </div>
            <ChevronLeft />
          </button>
        ))}
      </section>
      <section className="toolbar panel">
        <div className="filter-pills">
          {["open", "criticalSeverity", "high", "resolved", "all"].map(
            (item) => {
              const value = item === "criticalSeverity" ? "critical" : item;
              return (
                <button
                  className={filter === value ? "active" : ""}
                  onClick={() => setFilter(value)}
                  key={item}
                >
                  {t(item)}
                </button>
              );
            },
          )}
        </div>
      </section>
      <section className="alert-list incident-list">
        {actionError && <div className="error-banner" role="alert">{actionError}</div>}
        {visible.length ? (
          visible.map((alert) => (
            <article
              className={`alert-card incident-card severity-${alert.severity} ${alert.acknowledged_at ? "acknowledged" : ""} ${alert.status}`}
              key={alert.id}
            >
              <i className="severity-rail" />
              <div className="alert-icon">
                <AlertTriangle />
              </div>
              <div className="incident-copy">
                <div className="incident-meta">
                  <span className={`severity-badge ${alert.severity}`}>
                    {t(alert.severity)}
                  </span>
                  <span>
                    {alert.status === "open"
                      ? t("activeIncident")
                      : t("resolved")}
                  </span>
                  <TimeAgo timestamp={alert.created_at} language={language} />
                </div>
                <h2>{deviceNames[alert.ip] || alert.title}</h2>
                <p>{alert.message}</p>
                <div className="incident-device">
                  <Server />
                  <strong>{alert.ip}</strong>
                  <span>{alert.title}</span>
                </div>
                {alert.acknowledged_at && (
                  <div className="acknowledged-label">
                    <CheckCircle2 />
                    {t("acknowledgedBy")} {alert.acknowledged_by}
                  </div>
                )}
              </div>
              <div className="alert-side">
                {canManage && alert.status === "open" && !alert.acknowledged_at && (
                  <button
                    className="button primary"
                    disabled={actionBusy}
                    onClick={() => alertAction(`/acknowledge_alert/${alert.id}`, { method: "POST" })}
                  >
                    {t("acknowledge")}
                  </button>
                )}
                {canManage && alert.status === "open" && (
                  <button
                    className="button"
                    disabled={actionBusy}
                    onClick={() => alertAction(`/resolve_alert/${alert.id}`)}
                  >
                    {t("resolve")}
                  </button>
                )}
              </div>
            </article>
          ))
        ) : (
          <Empty t={t} />
        )}
      </section>
    </div>
  );
}

function HistoryPage({ t, language }) {
  const [days, setDays] = useState(7);
  const { report, loading, error, reload } = useHistoryReport(days);
  const normalized = (report?.daily_series || []).map((item, index) => ({
    name:
      item.label ||
      item.date ||
      new Date((item.ts || 0) * 1000).toLocaleDateString(
        language === "he" ? "he-IL" : "en-US",
        { day: "2-digit", month: "2-digit" },
      ) ||
      index,
    availability: item.availability_pct == null ? null : Number(item.availability_pct),
    disconnects: Number(item.disconnects || 0),
  }));
  const summary = report?.summary || {};
  const rankings = report?.rankings || {};
  const formatDate = (ts) =>
    new Date((ts || 0) * 1000).toLocaleString(
      language === "he" ? "he-IL" : "en-US",
      { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" },
    );
  return (
    <div className="page-stack history-page">
      <div className="page-heading history-heading">
        <div>
          <h1>{t("history")}</h1>
        </div>
        <div className="range-pills">
          {[
            [1, "day"],
            [7, "week"],
            [30, "month"],
            [90, "quarter"],
            [180, "halfYear"],
            [365, "year"],
          ].map(([value, label]) => (
            <button
              className={days === value ? "active" : ""}
              onClick={() => setDays(value)}
              key={value}
            >
              {t(label)}
            </button>
          ))}
        </div>
      </div>
      <ReportMethod t={t} />
      {loading && <div role="status" className="ops-empty">{t("loadingReport")}</div>}
      {error && <div role="alert" className="error-banner">{t("reportLoadFailed")}: {error}<button className="button" onClick={reload}>{t("reloadReport")}</button></div>}
      {report && <><section className="history-summary">
        {[
          ["availability", percent(summary.availability_pct), TrendingUp],
          ["disconnects", summary.disconnects || 0, WifiOff],
          ["recoveries", summary.recoveries || 0, CheckCircle2],
          ["affectedDevices", summary.devices_affected || 0, AlertTriangle],
        ].map(([key, value, Icon]) => (
          <article className="history-stat" key={key}>
            <Icon />
            <span>{t(key)}</span>
            <strong>{value}</strong>
          </article>
        ))}
      </section>
      <section className="history-grid">
        <article className="panel chart-panel wide">
          <div className="panel-title">
            <h2>{t("availabilityEstimate")}</h2>
            <span className="score">{percent(summary.availability_pct)}</span>
          </div>
          <div className="chart-wrap tall">
            <ResponsiveContainer>
              <AreaChart data={normalized}>
                <defs>
                  <linearGradient
                    id="historyAvailability"
                    x1="0"
                    y1="0"
                    x2="0"
                    y2="1"
                  >
                    <stop offset="0" stopColor="var(--accent)" stopOpacity=".52" />
                    <stop offset="1" stopColor="var(--accent)" stopOpacity="0" />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="var(--chart-grid)" vertical={false} />
                <XAxis
                  dataKey="name"
                  stroke="var(--chart-axis)"
                  tickLine={false}
                />
                <YAxis
                  domain={[0, 100]}
                  stroke="var(--chart-axis)"
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    background: "var(--chart-tooltip)",
                    border: "1px solid var(--line-strong)",
                    borderRadius: 14,
                  }}
                />
                <Area
                  dataKey="availability" name={t("availabilityEstimate")}
                  stroke="var(--accent)"
                  fill="url(#historyAvailability)"
                  strokeWidth={3}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </article>
        <article className="panel chart-panel">
          <div className="panel-title">
            <h2>{t("disconnects")}</h2>
            <span className="score danger-text">
              {summary.disconnects || 0}
            </span>
          </div>
          <div className="chart-wrap tall">
            <ResponsiveContainer>
              <BarChart data={normalized}>
                <CartesianGrid stroke="var(--chart-grid)" vertical={false} />
                <XAxis dataKey="name" hide />
                <YAxis hide />
                <Tooltip
                  contentStyle={{
                    background: "var(--chart-tooltip)",
                    border: "1px solid var(--line-strong)",
                    borderRadius: 14,
                  }}
                />
                <Bar
                  dataKey="disconnects" name={t("disconnects")}
                  fill="var(--red)"
                  radius={[8, 8, 2, 2]}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </article>
      </section>
      <section className="history-lower">
        <article className="panel ranking-panel">
          <div className="panel-title">
            <h2>{t("stableDevices")}</h2>
            <CheckCircle2 />
          </div>
          <div className="rank-list">
            {(rankings.stable || []).map((item, index) => (
              <div key={item.ip}>
                <b>{index + 1}</b>
                <span>
                  <strong>{item.name}</strong>
                  <small>{item.ip}</small>
                </span>
                <em>{item.availability_pct ?? item.value}%</em>
              </div>
            ))}
          </div>
        </article>
        <article className="panel ranking-panel">
          <div className="panel-title">
            <h2>{t("unstableDevices")}</h2>
            <AlertTriangle />
          </div>
          <div className="rank-list">
            {(rankings.unstable || []).map((item, index) => (
              <div key={item.ip}>
                <b>{index + 1}</b>
                <span>
                  <strong>{item.name}</strong>
                  <small>
                    {item.offline_count || 0} {t("disconnects")}
                  </small>
                </span>
                <em>{percent(item.availability_pct)}</em>
              </div>
            ))}
          </div>
        </article>
        <article className="panel changes-panel">
          <div className="panel-title">
            <h2>{t("recentChanges")}</h2>
            <History />
          </div>
          <div className="change-list">
            {(report?.recent_changes || []).slice(0, 8).map((item, index) => (
              <div key={`${item.ip}-${item.ts}-${index}`}>
                <StatusDot status={item.new_status} />
                <span>
                  <strong>{item.name}</strong>
                  <small>
                    {t(item.old_status)} → {t(item.new_status)}
                  </small>
                </span>
                <time>{formatDate(item.ts)}</time>
              </div>
            ))}
          </div>
        </article>
      </section></>}
    </div>
  );
}

export function Tools({ data, t, initialTarget = "" }) {
  const [target, setTarget] = useState(initialTarget);
  const [selected, setSelected] = useState("ping");
  const [ports, setPorts] = useState("80,443,554,8000,8080,22");
  const [result, setResult] = useState(null);
  const [running, setRunning] = useState(false);
  const tools = [
    ["ping", Activity],
    ["trace", Route],
    ["ports", ShieldAlert],
    ["dns", Globe2],
    ["speed", Gauge],
    ["free_ips", Network],
  ];
  const run = async () => {
    setRunning(true);
    setResult(null);
    try {
      setResult(
        await api("/tools/run", {
          method: "POST",
          body: JSON.stringify({ target, tools: [selected], ports }),
        }),
      );
    } catch (error) {
      setResult({ ok: false, error: error.message });
    } finally {
      setRunning(false);
    }
  };
  const toolResult = result?.tools?.[selected];
  const status = result?.overall_status || (result?.error ? "down" : "idle");
  const resultItems =
    toolResult?.items ||
    toolResult?.ports ||
    toolResult?.hops ||
    toolResult?.addresses ||
    [];
  const targetDevice = (data.devices || []).find(
    (device) => device.ip === target,
  );
  const assessmentKey = !toolResult
    ? ""
    : selected === "ping"
      ? Number(toolResult.loss_pct) === 0
        ? Number(toolResult.latency_avg_ms) < 40
          ? "pingExcellent"
          : Number(toolResult.latency_avg_ms) < 100
            ? "pingGood"
            : "pingSlow"
        : Number(toolResult.loss_pct) < 30
          ? "pingPacketLoss"
          : "pingUnavailable"
      : selected === "ports"
        ? Number(toolResult.open_ports)
          ? "portsFound"
          : "noOpenPorts"
        : selected === "trace"
          ? toolResult.hop_count
            ? "routeFound"
            : "routeUnavailable"
          : selected === "dns"
            ? toolResult.reverse_host
              ? "dnsResolved"
              : "dnsNotResolved"
            : selected === "speed"
              ? toolResult.ok
                ? "speedCompleted"
                : "speedFailed"
              : selected === "free_ips"
                ? "freeIpsFound"
                : status;
  const metrics = Object.entries(toolResult || {})
    .filter(
      ([key, value]) =>
        !["ok", "status", "output", "target", "command"].includes(key) &&
        ["string", "number", "boolean"].includes(typeof value),
    )
    .slice(0, 8);
  const metricLabels = {
    transmitted: t("transmittedPackets"),
    received: t("receivedPackets"),
    loss_pct: t("packetLoss"),
    latency_min_ms: t("minimumLatency"),
    latency_avg_ms: t("averageLatency"),
    latency_max_ms: t("maximumLatency"),
    open_ports: t("openPorts"),
    checked_ports: t("checkedPorts"),
    hop_count: t("hopCount"),
    download_mbps: t("downloadSpeed"),
    upload_mbps: t("uploadSpeed"),
    ping_ms: t("latency"),
    available: t("availableAddresses"),
    checked: t("checkedAddresses"),
    reverse_host: t("reverseHost"),
  };
  const chartData = !toolResult
    ? []
    : selected === "ping"
      ? [
          { name: t("minimum"), value: Number(toolResult.latency_min_ms || 0) },
          { name: t("average"), value: Number(toolResult.latency_avg_ms || 0) },
          { name: t("maximum"), value: Number(toolResult.latency_max_ms || 0) },
        ]
      : selected === "trace"
        ? (toolResult.hops || []).map((hop) => ({
            name: String(hop.hop),
            value: Number(hop.latency_ms || 0),
          }))
        : selected === "ports"
          ? [
              { name: t("open"), value: Number(toolResult.open_ports || 0) },
              {
                name: t("closed"),
                value: Math.max(
                  0,
                  Number(toolResult.checked_ports || 0) -
                    Number(toolResult.open_ports || 0),
                ),
              },
            ]
          : selected === "speed"
            ? [
                {
                  name: t("download"),
                  value: Number(toolResult.download_mbps || 0),
                },
                {
                  name: t("upload"),
                  value: Number(toolResult.upload_mbps || 0),
                },
              ]
            : selected === "free_ips"
              ? [
                  {
                    name: t("available"),
                    value: Number(toolResult.available || 0),
                  },
                  {
                    name: t("used"),
                    value: Math.max(
                      0,
                      Number(toolResult.checked || 0) -
                        Number(toolResult.available || 0),
                    ),
                  },
                ]
              : [
                  {
                    name: "DNS",
                    value:
                      (toolResult.addresses || []).length +
                      (toolResult.reverse_host ? 1 : 0),
                  },
                ];
  return (
    <div className="page-stack tools-page">
      <div className="page-heading tools-heading">
        <div>
          <span className="eyebrow">{t("diagnosticsLab")}</span>
          <h1>{t("tools")}</h1>
          <p>{t("toolsDescription")}</p>
        </div>
        <span className={`result-status ${status}`}>
          {running ? t("scanning") : t(status)}
        </span>
      </div>
      <section className="tool-workbench">
        <article className="panel tool-command-card">
          <div className="tool-selector">
            {tools.map(([key, Icon]) => (
              <button
                className={selected === key ? "active" : ""}
                onClick={() => {
                  setSelected(key);
                  setResult(null);
                }}
                key={key}
              >
                <Icon />
                <span>{key === "free_ips" ? t("freeIps") : t(key)}</span>
              </button>
            ))}
          </div>
          <div className="tool-target-card">
            <label>
              <span>{t("target")}</span>
              <div className="tool-target-input">
                <Search />
                <input
                  value={target}
                  onChange={(event) => setTarget(event.target.value)}
                  placeholder="192.168.1.100"
                  list="device-ips"
                />
              </div>
              <datalist id="device-ips">
                {(data.devices || []).map((device) => (
                  <option value={device.ip} key={device.ip}>
                    {device.display_name}
                  </option>
                ))}
              </datalist>
            </label>
            {targetDevice && (
              <div className="target-device-chip">
                <StatusDot status={targetDevice.status} />
                <div>
                  <strong>
                    {targetDevice.display_name ||
                      targetDevice.name ||
                      targetDevice.ip}
                  </strong>
                  <small>
                    {targetDevice.category || t("uncategorized")} ·{" "}
                    {targetDevice.vendor || "—"}
                  </small>
                </div>
              </div>
            )}
            {selected === "ports" && (
              <label className="ports-field">
                <span>{t("ports")}</span>
                <input
                  value={ports}
                  onChange={(event) => setPorts(event.target.value)}
                  placeholder="80,443 or 1-1024"
                />
              </label>
            )}
            <button
              className="button primary tool-run"
              onClick={run}
              disabled={
                running ||
                (!target && !["speed", "free_ips"].includes(selected))
              }
            >
              {running ? <RefreshCw className="spin" /> : <Play />}
              {running ? t("scanning") : t("run")}
            </button>
          </div>
        </article>
        <article className={`panel diagnostic-result visual-result ${status}`}>
          {!result ? (
            <div className="diagnostic-empty">
              <span className="result-orb idle">
                <Activity />
              </span>
              <strong>{t("readyForTest")}</strong>
              <p>{t("selectAndRunTest")}</p>
            </div>
          ) : result.error ? (
            <div className="diagnostic-error">
              <AlertTriangle />
              <strong>{t("testFailed")}</strong>
              <p>{result.error}</p>
            </div>
          ) : (
            <div className="result-body">
              <div className="result-hero">
                <span className={`result-orb ${status}`}>
                  {status === "healthy" ? <CheckCircle2 /> : <AlertTriangle />}
                </span>
                <div>
                  <small>{t("diagnosticResult")}</small>
                  <h2>{t(assessmentKey)}</h2>
                  <p>{result.target}</p>
                </div>
                <span className={`result-status ${status}`}>{t(status)}</span>
              </div>
              <p className="result-explanation">{t(`${assessmentKey}Help`)}</p>
              <div className="visual-result-grid">
                <div className="result-chart">
                  <div className="panel-title">
                    <h3>{t("visualSummary")}</h3>
                    <TrendingUp />
                  </div>
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={chartData}>
                      <CartesianGrid
                        stroke="var(--chart-grid)"
                        vertical={false}
                      />
                      <XAxis
                        dataKey="name"
                        stroke="var(--chart-axis)"
                        tickLine={false}
                      />
                      <YAxis hide />
                      <Tooltip
                        contentStyle={{
                          background: "var(--chart-tooltip)",
                          border: "1px solid var(--line-strong)",
                          borderRadius: 12,
                        }}
                      />
                      <Bar
                        dataKey="value"
                        fill={
                          status === "down"
                            ? "#ff5d73"
                            : status === "degraded"
                              ? "#ffb52e"
                              : "#35d49a"
                        }
                        radius={[8, 8, 3, 3]}
                      />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
                <div className="result-metrics">
                  {metrics.slice(0, 6).map(([key, value]) => (
                    <div key={key}>
                      <span>
                        {metricLabels[key] || key.replaceAll("_", " ")}
                      </span>
                      <strong>{String(value)}</strong>
                    </div>
                  ))}
                </div>
              </div>
              <details className="advanced-result">
                <summary>{t("advancedDetails")}</summary>
                {resultItems.length > 0 && (
                  <div className="result-list">
                    {resultItems.slice(0, 50).map((item, index) => {
                      const value =
                        typeof item === "string"
                          ? item
                          : item.ip ||
                            item.port ||
                            item.address ||
                            item.hop ||
                            index + 1;
                      const detail =
                        typeof item === "string"
                          ? t("ready")
                          : item.open === true
                            ? t("open")
                            : item.open === false
                              ? t("closed")
                              : item.status || item.name || item.service || "—";
                      return (
                        <div key={index}>
                          <code>{value}</code>
                          <span>{detail}</span>
                        </div>
                      );
                    })}
                  </div>
                )}
                {toolResult?.output && <pre>{toolResult.output}</pre>}
              </details>
            </div>
          )}
        </article>
      </section>
    </div>
  );
}

export function AuthScreen({ setupRequired, onAuthenticated }) {
  const [form, setForm] = useState({
    username: "",
    password: "",
    display_name: "",
  });
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (event) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api(setupRequired ? "/auth/setup" : "/auth/login", {
        method: "POST",
        body: JSON.stringify(form),
      });
      await onAuthenticated();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <main className="auth-screen">
      <section className="auth-card">
        <Logo />
        <div className="auth-intro">
          <h1>{setupRequired ? "יצירת מנהל ראשי" : "כניסה מאובטחת"}</h1>
          {setupRequired && <p>סיסמה באורך 8 תווים לפחות.</p>}
        </div>
        <form onSubmit={submit}>
          {setupRequired && (
            <label>
              שם תצוגה
              <input
                autoComplete="name"
                value={form.display_name}
                onChange={(e) =>
                  setForm({ ...form, display_name: e.target.value })
                }
              />
            </label>
          )}
          <label>
            שם משתמש
            <input
              autoFocus
              autoComplete="username"
              required
              minLength="3"
              value={form.username}
              onChange={(e) => setForm({ ...form, username: e.target.value })}
            />
          </label>
          <label>
            סיסמה
            <input
              type="password"
              autoComplete={setupRequired ? "new-password" : "current-password"}
              required
              minLength="8"
              value={form.password}
              onChange={(e) => setForm({ ...form, password: e.target.value })}
            />
          </label>
          {error && (
            <div className="auth-error">
              <AlertTriangle />
              {error}
            </div>
          )}
          <button className="button primary auth-submit" disabled={busy}>
            {busy ? <RefreshCw className="spin" /> : <LockKeyhole />}
            {setupRequired ? "צור חשבון מנהל" : "כניסה"}
          </button>
        </form>
      </section>
    </main>
  );
}

export function UserManagement({ t, currentUser }) {
  const [users, setUsers] = useState([]);
  const [createOpen, setCreateOpen] = useState(false);
  const [draft, setDraft] = useState({
    username: "",
    display_name: "",
    password: "",
    role: "user",
    viewer_edge_to_edge: false,
    can_manage_alerts: false,
  });
  const [message, setMessage] = useState("");
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const mutationLock = useRef(false);
  const [search, setSearch] = useState("");
  const [resetUser, setResetUser] = useState(null);
  const [password, setPassword] = useState("");
  const mutate = async (task) => {
    if (mutationLock.current) return;
    mutationLock.current = true; setBusy(true); setMessage(""); setFailed(false);
    try { await task(); await load(); }
    catch (error) { setFailed(true); setMessage(error.message); }
    finally { mutationLock.current = false; setBusy(false); }
  };
  const load = () =>
    api("/admin/users")
      .then((result) => setUsers(result.users || []))
      .catch((error) => { setFailed(true); setMessage(error.message); });
  useEffect(() => {
    load();
  }, []);
  const create = () => mutate(async () => {
    await api("/admin/users", { method: "POST", body: JSON.stringify(draft) });
    setDraft({
      username: "",
      display_name: "",
      password: "",
      role: "user",
      viewer_edge_to_edge: false,
      can_manage_alerts: false,
    });
    setMessage(t("userCreated"));
    setCreateOpen(false);
  });
  const update = (user, next) => mutate(async () => {
    await api(`/admin/users/${user.id}`, {
      method: "PATCH",
      body: JSON.stringify({ ...user, ...next }),
    });
    setMessage(t("settingsSaved"));
    setResetUser(null); setPassword("");
  });
  const remove = async (user) => {
    if (user.is_primary || user.id === currentUser?.id || !window.confirm(`${t("delete")} ${user.username}?`)) return;
    await mutate(async () => {
      await api(`/admin/users/${user.id}`, { method: "DELETE" });
      setMessage(t("userDeleted"));
    });
  };
  return (
    <div className="users-panel">
      <div className="settings-title">
        <Users />
        <div>
          <h2>{t("userManagement")}</h2>
          <p>{t("userManagementHelp")}</p>
        </div>
        <button className="button primary settings-title-action" onClick={() => { setMessage(""); setCreateOpen(true); }} disabled={busy}>
          <UserPlus /> {t("addUser")}
        </button>
      </div>
      <div className="user-overview"><span><strong>{users.length}</strong>{t("users")}</span><span><strong>{users.filter(user => user.active).length}</strong>{t("active")}</span><span><strong>{users.filter(user => user.role === "admin" && user.active).length}</strong>{t("adminMode")}</span></div>
      <div className="role-guide">{["admin", "user", "viewer", "control"].map(role => <div key={role}><strong>{t(`${role}Mode`)}</strong><small>{t(`roleHelp_${role}`)}</small></div>)}</div>
      <label className="user-search">{t("searchUsers")}<input type="search" value={search} onChange={event => setSearch(event.target.value)} /></label>
      {resetUser && <div className="modal-backdrop"><form className="modal-card admin-form-modal" role="dialog" aria-label={t("resetPassword")} onSubmit={event => { event.preventDefault(); update(resetUser, { password }); }}><button type="button" className="modal-close" disabled={busy} aria-label={t("close")} onClick={() => setResetUser(null)}><X /></button><h2>{t("resetPassword")}</h2><p>{resetUser.display_name || resetUser.username} · {t("sessionsRevokedHelp")}</p><label>{t("password")}<input type="password" autoComplete="new-password" minLength={8} required value={password} onChange={event => setPassword(event.target.value)} /></label>{failed && message && <div className="error-banner" role="alert">{message}</div>}<button className="button primary" disabled={busy || password.length < 8}>{t("save")}</button></form></div>}
      {createOpen && <div className="modal-backdrop" onMouseDown={(event) => event.target === event.currentTarget && !busy && setCreateOpen(false)}>
      <div className="modal-card admin-form-modal" role="dialog" aria-label={t("addUser")}>
        <button className="modal-close" aria-label={t("close")} disabled={busy} onClick={() => setCreateOpen(false)}><X /></button>
        <span className="eyebrow">{t("userManagement")}</span>
        <h1>{t("addUser")}</h1>
        <div className="user-create-card">
        {failed && message && <div className="error-banner" role="alert">{message}</div>}
        <div className="form-grid">
          <label>
            {t("username")}
            <input
              value={draft.username}
              onChange={(e) => setDraft({ ...draft, username: e.target.value })}
            />
          </label>
          <label>
            {t("displayName")}
            <input
              value={draft.display_name}
              onChange={(e) =>
                setDraft({ ...draft, display_name: e.target.value })
              }
            />
          </label>
          <label>
            {t("password")}
            <input
              type="password"
              value={draft.password}
              onChange={(e) => setDraft({ ...draft, password: e.target.value })}
            />
          </label>
          <label>
            {t("role")}
            <select
              value={draft.role}
              onChange={(e) => {
                const role = e.target.value;
                setDraft({
                  ...draft,
                  role,
                  viewer_edge_to_edge:
                    role === "control" ? true : draft.viewer_edge_to_edge,
                  can_manage_alerts:
                    role === "control" ? false : draft.can_manage_alerts,
                });
              }}
            >
              <option value="admin">Admin</option>
              <option value="user">User</option>
              <option value="viewer">Viewer</option>
              <option value="control">Control</option>
            </select>
          </label>
        </div>
        <button
          type="button"
          className={`setting-toggle ${draft.viewer_edge_to_edge ? "active" : ""}`}
          disabled={draft.role === "control"}
          onClick={() =>
            setDraft({
              ...draft,
              viewer_edge_to_edge: !draft.viewer_edge_to_edge,
            })
          }
        >
          <span />
          <div>
            <strong>{t("edgeToEdge")}</strong>
            <small>{t("edgeToEdgeHelp")}</small>
          </div>
        </button>
        <button
          type="button"
          className={`setting-toggle ${draft.can_manage_alerts ? "active" : ""}`}
          disabled={draft.role === "control"}
          onClick={() =>
            setDraft({ ...draft, can_manage_alerts: !draft.can_manage_alerts })
          }
        >
          <span />
          <div>
            <strong>{t("manageAlertsPermission")}</strong>
            <small>{t("manageAlertsPermissionHelp")}</small>
          </div>
        </button>
        <button
          className="button primary"
          onClick={create}
          disabled={busy || draft.username.trim().length < 3 || draft.password.length < 8}
        >
          <UserPlus />
          {t("addUser")}
        </button>
      </div>
      </div></div>}
      {message && !createOpen && !resetUser && <div className={failed ? "error-banner" : "success-banner"} role={failed ? "alert" : "status"}>{message}</div>}
      <div className="user-list">
        {users.filter(user => `${user.username} ${user.display_name} ${user.role}`.toLowerCase().includes(search.toLowerCase())).map((user) => (
          <article key={user.id}>
            <div className="user-avatar">
              {(user.display_name || user.username).slice(0, 1).toUpperCase()}
            </div>
            <div>
              <strong>{user.display_name || user.username}</strong>
              <small>
                @{user.username} · {t(`${user.role}Mode`)}
              </small>
              <small>{t("lastLogin")}: {user.last_login ? new Date(user.last_login * 1000).toLocaleString() : t("never")}</small>
            </div>
            <select
              value={user.role}
              aria-label={`${t("role")} ${user.username}`}
              disabled={busy || user.is_primary || user.id === currentUser?.id}
              onChange={(e) => update(user, { role: e.target.value })}
            >
              <option value="admin">Admin</option>
              <option value="user">User</option>
              <option value="viewer">Viewer</option>
              <option value="control">Control</option>
            </select>
            <button
              className={`mini-toggle ${user.viewer_edge_to_edge ? "active" : ""}`}
              disabled={busy || user.role === "control"}
              onClick={() =>
                update(user, { viewer_edge_to_edge: !user.viewer_edge_to_edge })
              }
            >
              {t("edgeToEdge")}
            </button>
            <button
              className={`mini-toggle ${user.can_manage_alerts ? "active" : ""}`}
              disabled={busy || user.role === "control"}
              onClick={() =>
                update(user, { can_manage_alerts: !user.can_manage_alerts })
              }
            >
              {t("manageAlertsPermission")}
            </button>
            <button
              className={`mini-toggle ${user.active ? "active" : ""}`}
              disabled={busy || user.is_primary || user.id === currentUser?.id}
              onClick={() => update(user, { active: !user.active })}
            >
              {user.active ? t("active") : t("disabled")}
            </button>
            <button className="icon-button" disabled={busy} aria-label={`${t("resetPassword")} ${user.username}`} title={t("resetPassword")} onClick={() => { setResetUser(user); setPassword(""); setMessage(""); }}><LockKeyhole /></button>
            <button className="icon-button danger" disabled={busy || user.is_primary || user.id === currentUser?.id} title={user.is_primary ? t("primaryAdminProtected") : t("delete")} onClick={() => remove(user)}><Trash2 /></button>
          </article>
        ))}
      </div>
    </div>
  );
}

function OperationsManagement({ t, refresh }) {
  const [labels, setLabels] = useState({ categories: [], tags: [] });
  const [recycled, setRecycled] = useState([]);
  const [draft, setDraft] = useState({
    kind: "category",
    name: "",
    color: "#5da9ff",
    icon: "boxes",
  });
  const [cleanupResult, setCleanupResult] = useState(null);
  const load = async () => {
    const [labelData, recycleData] = await Promise.all([
      api("/labels"),
      api("/recycle-bin"),
    ]);
    setLabels(labelData);
    setRecycled(recycleData.devices || []);
  };
  useEffect(() => {
    load();
  }, []);
  const saveLabel = async () => {
    await api("/labels", { method: "POST", body: JSON.stringify(draft) });
    setDraft({ ...draft, name: "" });
    load();
    refresh();
  };
  const cleanupInventory = async () => {
    if (!confirm(t("cleanupInventoryConfirm"))) return;
    const result = await api("/admin/inventory/cleanup", { method: "POST" });
    setCleanupResult(result);
    await load();
    await refresh();
  };
  return (
    <div className="operations-admin">
      <div className="settings-title">
        <Tag />
        <div>
          <h2>{t("operationsManagement")}</h2>
          <p>{t("operationsManagementHelp")}</p>
        </div>
      </div>
      <div className="operations-actions">
        <button
          className="button danger"
          onClick={async () => {
            if (!confirm(t("trashOfflineConfirm"))) return;
            await api("/recycle-bin/trash-offline", { method: "POST" });
            load();
            refresh();
          }}
        >
          <WifiOff />
          {t("trashAllOffline")}
        </button>
        <button className="button danger" onClick={cleanupInventory}>
          <ShieldAlert />
          {t("cleanupInventory")}
        </button>
        <button
          className="button"
          onClick={async () => {
            await api("/admin/backup-now", { method: "POST" });
            load();
          }}
        >
          <Database />
          {t("backupNow")}
        </button>
      </div>
      {cleanupResult && (
        <div className="cleanup-result">
          <CheckCircle2 />
          <strong>{t("cleanupComplete")}</strong>
          <span>
            {cleanupResult.offline || 0} {t("offline")} ·{" "}
            {cleanupResult.duplicates || 0} {t("duplicates")}
          </span>
        </div>
      )}
      <section className="admin-grid">
        <article className="admin-card">
          <h3>{t("categoriesAndTags")}</h3>
          <div className="label-builder">
            <select
              value={draft.kind}
              onChange={(e) => setDraft({ ...draft, kind: e.target.value })}
            >
              <option value="category">{t("category")}</option>
              <option value="tag">{t("tags")}</option>
            </select>
            <input
              value={draft.name}
              onChange={(e) => setDraft({ ...draft, name: e.target.value })}
              placeholder={t("name")}
            />
            <input
              type="color"
              value={draft.color}
              onChange={(e) => setDraft({ ...draft, color: e.target.value })}
            />
            <select
              value={draft.icon}
              onChange={(e) => setDraft({ ...draft, icon: e.target.value })}
            >
              <option value="boxes">Boxes</option>
              <option value="server">Server</option>
              <option value="camera">Camera</option>
              <option value="wifi">Wi-Fi</option>
              <option value="shield">Shield</option>
              <option value="tag">Tag</option>
            </select>
            <button
              className="button primary"
              disabled={!draft.name.trim()}
              onClick={saveLabel}
            >
              <Plus />
              {t("add")}
            </button>
          </div>
          <div className="label-cloud">
            {[...(labels.categories || []), ...(labels.tags || [])].map(
              (item) => (
                <span
                  style={{ "--label-color": item.color }}
                  key={`${item.kind}-${item.name}`}
                >
                  <i />
                  {item.name}
                  <small>{t(item.kind)}</small>
                </span>
              ),
            )}
          </div>
        </article>
        <article className="admin-card">
          <h3>{t("recycleBin")}</h3>
          <p>{t("recycleBinHelp")}</p>
          <div className="admin-list">
            {recycled.map((device) => (
              <div key={device.ip}>
                <StatusDot status="offline" />
                <span>
                  <strong>
                    {device.display_name || device.name || device.ip}
                  </strong>
                  <small>{device.ip}</small>
                </span>
                <button
                  className="button"
                  onClick={async () => {
                    await api(`/recycle-bin/${device.ip}/restore`, {
                      method: "POST",
                    });
                    load();
                    refresh();
                  }}
                >
                  {t("restore")}
                </button>
                <button
                  className="icon-button danger-text"
                  onClick={async () => {
                    await api(`/recycle-bin/${device.ip}`, {
                      method: "DELETE",
                    });
                    load();
                  }}
                >
                  <X />
                </button>
              </div>
            ))}
            {!recycled.length && <Empty t={t} />}
          </div>
        </article>
      </section>
      <article className="admin-card audit-card">
        <div className="panel-title">
          <div>
            <h3>{t("auditLog")}</h3>
            <p>{t("auditLogHelp")}</p>
          </div>
          <button
            className="button danger"
            onClick={async () => {
              await api("/alerts?scope=resolved", { method: "DELETE" });
              refresh();
            }}
          >
            {t("clearResolvedAlerts")}
          </button>
        </div>
        <button className="button" onClick={() => { location.hash = "#/settings/auditLog"; }}><History />{t("auditLog")} <ArrowUpRight /></button>
      </article>
    </div>
  );
}

function LabelManager({ data, t, refresh }) {
  const empty = {
    id: 0,
    kind: "category",
    name: "",
    color: "#5da9ff",
    icon: "boxes",
    sort_order: 0,
    control_visible: true,
  };
  const [draft, setDraft] = useState(empty);
  const [message, setMessage] = useState("");
  const editing = Boolean(draft.id || draft.original_name);
  const items = [
    ...(data.labels?.categories || []),
    ...(data.labels?.tags || []),
  ];
  const PreviewIcon = categoryIcons[draft.icon] || Tag;
  const save = async () => {
    if (draft.id) {
      await api(`/labels/${draft.id}`, {
        method: "PATCH",
        body: JSON.stringify(draft),
      });
    } else {
      await api("/labels", { method: "POST", body: JSON.stringify(draft) });
    }
    setDraft(empty);
    setMessage(t("labelSaved"));
    await refresh();
  };
  const remove = async (item) => {
    if (!confirm(t("deleteLabelConfirm"))) return;
    await api(`/labels/${item.id}`, { method: "DELETE" });
    if (draft.id === item.id) setDraft(empty);
    await refresh();
  };
  return (
    <div className="label-manager">
      <div className="settings-title">
        <Tag />
        <div>
          <h2>{t("categoriesAndTags")}</h2>
          <p>{t("labelManagerHelp")}</p>
        </div>
      </div>
      <section className="label-editor">
        <div className="label-editor-mode">
          <span className="eyebrow">{t(editing ? "editMode" : "createMode")}</span>
          <strong>{t(editing ? "editingExistingLabel" : "creatingNewLabel")}</strong>
        </div>
        <div className="label-preview" style={{ "--label-color": draft.color }}>
          <span>
            {draft.kind === "category" ? <CategoryIcon name={draft.icon} category={draft.name || ""} size={40} /> : <PreviewIcon />}
          </span>
          <div>
            <small>{t(draft.kind === "category" ? "category" : "tags")}</small>
            <strong>{draft.name || t("newLabel")}</strong>
          </div>
        </div>
        <div className="form-grid label-definition-fields">
          <label className="label-field-type">
            {t("type")}
            <select
              disabled={Boolean(draft.id)}
              value={draft.kind}
              onChange={(e) => setDraft({ ...draft, kind: e.target.value })}
            >
              <option value="category">{t("category")}</option>
              <option value="tag">{t("tags")}</option>
            </select>
          </label>
          <label className="label-field-name">
            {t("name")}
            <input
              value={draft.name}
              onChange={(e) => setDraft({ ...draft, name: e.target.value })}
            />
          </label>
          <label className="label-field-color">
            {t("color")}
            <input
              type="color"
              value={draft.color}
              onChange={(e) => setDraft({ ...draft, color: e.target.value })}
            />
          </label>
          <label className="label-field-icon">
            {t("icon")}
            <select
              value={draft.icon}
              onChange={(e) => setDraft({ ...draft, icon: e.target.value })}
            >
              {categoryIconOptions.map(
                (icon) => (
                  <option value={icon} key={icon}>
                    {t(icon)}
                  </option>
                ),
              )}
            </select>
          </label>
          {draft.kind === "category" && <label className="label-field-order">
            {t("controlRoomOrder")}
            <input type="number" min="0" max="9999" value={draft.sort_order ?? 0} onChange={(e) => setDraft({ ...draft, sort_order: Number(e.target.value) })} />
          </label>}
        </div>
        {draft.kind === "category" && <button type="button" className={`setting-toggle label-control-toggle ${draft.control_visible ? "active" : ""}`} onClick={() => setDraft({ ...draft, control_visible: !draft.control_visible })}><span/><div><strong>{t("showInControlRoom")}</strong><small>{t("showInControlRoomHelp")}</small></div></button>}
        <div className="label-editor-actions">
          {editing && (
            <button className="button" onClick={() => setDraft(empty)}>
              {t("cancel")}
            </button>
          )}
          <button
            className="button primary"
            disabled={!draft.name.trim()}
            onClick={save}
          >
            {editing ? <Pencil /> : <Plus />}
            {t(editing ? "saveChanges" : "add")}
          </button>
        </div>
      </section>
      {message && (
        <div className="success-banner">
          <CheckCircle2 />
          {message}
        </div>
      )}
      <section className="label-library">
        <div className="panel-title">
          <div>
            <h3>{t("labelLibrary")}</h3>
            <p>{t("labelLibraryHelp")}</p>
          </div>
          <strong>{items.length}</strong>
        </div>
        <div>
          {items.map((item) => (
            <article key={`${item.kind}-${item.name}`} style={{ "--label-color": item.color }}>
              <span className="label-swatch">
                <Tag />
              </span>
              <div>
                <strong>{item.name}</strong>
                <small>
                  {t(item.kind === "category" ? "category" : "tags")} ·{" "}
                  {item.icon}{item.kind === "category" ? ` · ${t("controlRoomOrder")} ${item.sort_order ?? 0} · ${t(item.control_visible ? "visible" : "hidden")}` : ""}
                </small>
              </div>
              <button
                className="icon-button"
                onClick={() => setDraft({ ...item, original_name: item.name })}
              >
                <Pencil />
              </button>
              <button
                className="icon-button danger-text"
                disabled={!item.id}
                onClick={() => remove(item)}
              >
                <Trash2 />
              </button>
            </article>
          ))}
        </div>
      </section>
    </div>
  );
}

function NotificationManagement({ t, enableNotifications }) {
  const [rules, setRules] = useState([]);
  const [audit, setAudit] = useState([]);
  const [filters, setFilters] = useState({ actor: "", action: "", outcome: "", date_from: "", date_to: "" });
  const [ruleOpen, setRuleOpen] = useState(false);
  const [draft, setDraft] = useState({ name: "", trigger_type: "device_offline", severity: "high", category: "", tag: "", critical_only: false, sound: true, toast: true, pwa: true });
  const loadRules = () => api("/alert-rules").then((result) => setRules(result.rules || []));
  const loadAudit = () => {
    const params = new URLSearchParams({ limit: "250" });
    Object.entries(filters).forEach(([key, value]) => {
      if (!value) return;
      params.set(key, key.startsWith("date_") ? String(Math.floor(new Date(value).getTime() / 1000)) : value);
    });
    return api(`/audit?${params}`).then((result) => setAudit(result.records || []));
  };
  useEffect(() => { loadRules(); loadAudit(); }, []);
  const saveRule = async () => {
    await api("/alert-rules", { method: "POST", body: JSON.stringify({
      name: draft.name,
      trigger_type: draft.trigger_type,
      severity: draft.severity,
      condition: { category: draft.category, tag: draft.tag, critical: draft.critical_only || undefined },
      action: { sound: draft.sound, toast: draft.toast, pwa: draft.pwa },
      enabled: true,
    }) });
    setRuleOpen(false);
    setDraft({ name: "", trigger_type: "device_offline", severity: "high", category: "", tag: "", critical_only: false, sound: true, toast: true, pwa: true });
    loadRules();
  };
  const toggleRule = async (rule) => {
    await api(`/alert-rules/${rule.id}`, { method: "PATCH", body: JSON.stringify({ enabled: !rule.enabled }) });
    loadRules();
  };
  return <div className="notification-management">
    <div className="settings-title"><Bell /><div><h2>{t("notification")}</h2><p>{t("notificationCenterHelp")}</p></div><button className="button primary settings-title-action" onClick={() => setRuleOpen(true)}><Plus />{t("addRule")}</button></div>
    <section className="notification-channels">
      <article><Bell /><div><strong>PWA / Browser</strong><small>{t("notificationChannelHelp")}</small></div><button className="button" onClick={enableNotifications}>{t("enableNotifications")}</button></article>
      <article><Volume2 /><div><strong>{t("disconnectSound")}</strong><small>{t("disconnectSoundHelp")}</small></div><span className="healthy-label">{t("ready")}</span></article>
    </section>
    <section className="rules-panel"><div className="panel-title"><div><h3>{t("systemRules")}</h3><p>{t("triggerConditionAction")}</p></div><strong>{rules.length}</strong></div>
      <div className="rules-list">{rules.map((rule) => <article key={rule.id}><i className={`severity-dot ${rule.severity}`} /><div><strong>{rule.name}</strong><small>{rule.trigger_type} · {rule.severity}</small></div><button className={`mini-toggle ${rule.enabled ? "active" : ""}`} onClick={() => toggleRule(rule)}>{rule.enabled ? t("active") : t("disabled")}</button><button className="icon-button danger-text" onClick={async () => { await api(`/alert-rules/${rule.id}`, { method: "DELETE" }); loadRules(); }}><Trash2 /></button></article>)}</div>
    </section>
    <section className="audit-panel"><div className="panel-title"><div><h3>{t("auditLog")}</h3><p>{t("auditLogHelp")}</p></div></div>
      <div className="audit-filters"><input placeholder={t("username")} value={filters.actor} onChange={(e) => setFilters({ ...filters, actor: e.target.value })}/><input placeholder={t("actions")} value={filters.action} onChange={(e) => setFilters({ ...filters, action: e.target.value })}/><select value={filters.outcome} onChange={(e) => setFilters({ ...filters, outcome: e.target.value })}><option value="">{t("all")}</option><option value="success">Success</option><option value="failed">Failed</option></select><input type="date" value={filters.date_from} onChange={(e) => setFilters({ ...filters, date_from: e.target.value })}/><input type="date" value={filters.date_to} onChange={(e) => setFilters({ ...filters, date_to: e.target.value })}/><button className="button" onClick={loadAudit}><Search />{t("search")}</button></div>
      <div className="audit-table">{audit.map((record) => <article key={record.id}><time>{new Date(Number(record.ts) * 1000).toLocaleString()}</time><strong>{record.action}</strong><span>{record.actor || "system"}</span><code>{record.target || "—"}</code><em className={record.outcome === "success" ? "healthy-label" : "danger-text"}>{record.outcome}</em></article>)}</div>
    </section>
    {ruleOpen && <div className="modal-backdrop" onMouseDown={(event) => event.target === event.currentTarget && setRuleOpen(false)}><section className="modal-card admin-form-modal"><button className="modal-close" onClick={() => setRuleOpen(false)}><X /></button><span className="eyebrow">{t("triggerConditionAction")}</span><h1>{t("addRule")}</h1><div className="form-grid"><label>{t("name")}<input value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })}/></label><label>{t("trigger")}<select value={draft.trigger_type} onChange={(e) => setDraft({ ...draft, trigger_type: e.target.value })}><option value="device_offline">{t("deviceOffline")}</option><option value="critical_offline">{t("criticalOffline")}</option><option value="device_unstable">{t("deviceUnstable")}</option><option value="device_recovered">{t("recoveries")}</option><option value="new_device">{t("newDevices")}</option></select></label><label>{t("severity")}<select value={draft.severity} onChange={(e) => setDraft({ ...draft, severity: e.target.value })}><option value="info">Info</option><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option></select></label><label>{t("category")}<input value={draft.category} onChange={(e) => setDraft({ ...draft, category: e.target.value })}/></label><label>{t("tags")}<input value={draft.tag} onChange={(e) => setDraft({ ...draft, tag: e.target.value })}/></label></div><div className="rule-actions">{[["sound", t("sound")],["toast", "Toast"],["pwa", "PWA"]].map(([key,label]) => <button key={key} className={`mini-toggle ${draft[key] ? "active" : ""}`} onClick={() => setDraft({ ...draft, [key]: !draft[key] })}>{label}</button>)}</div><div className="modal-actions"><button className="button" onClick={() => setRuleOpen(false)}>{t("cancel")}</button><button className="button primary" disabled={!draft.name.trim()} onClick={saveRule}><Plus />{t("addRule")}</button></div></section></div>}
  </div>;
}

function BackupManagement({ t }) {
  const [state, setState] = useState({ target: "data", retention: 3, enabled: true, backups: [] });
  const [busy, setBusy] = useState(false);
  const load = () => api("/admin/backups").then(setState);
  useEffect(() => { load(); }, []);
  const save = async () => { setBusy(true); try { setState(await api("/admin/backups/settings", { method: "POST", body: JSON.stringify(state) })); } finally { setBusy(false); } };
  const backupNow = async () => { setBusy(true); try { await api("/admin/backup-now", { method: "POST" }); await load(); } finally { setBusy(false); } };
  return <section className="backup-management"><div className="panel-title"><div><h3>{t("backups")}</h3><p>{t("backupsHelp")}</p></div><Database /></div><div className="backup-settings"><button className={`setting-toggle ${state.enabled ? "active" : ""}`} onClick={() => setState({ ...state, enabled: !state.enabled })}><span/><div><strong>{t("automaticBackup")}</strong><small>{t("automaticBackupHelp")}</small></div></button><label>{t("backupLocation")}<select value={state.target || "data"} onChange={(e) => setState({ ...state, target: e.target.value })}><option value="data">/data</option><option value="share">/share</option></select></label><label>{t("retention")}<input type="number" min="1" max="10" value={state.retention || 3} onChange={(e) => setState({ ...state, retention: Number(e.target.value) })}/></label><button className="button" disabled={busy} onClick={save}>{t("save")}</button><button className="button primary" disabled={busy} onClick={backupNow}><Database />{t("backupNow")}</button></div><div className="backup-list">{(state.backups || []).map((item) => <article key={item.name}><Database/><div><strong>{item.name}</strong><small>{item.size_human || item.size || ""}</small></div><time>{item.modified ? new Date(item.modified * 1000).toLocaleString() : ""}</time></article>)}</div></section>;
}

function SystemReset({ t, currentUser, refresh }) {
  const [armed, setArmed] = useState(false);
  const [form, setForm] = useState({ username: currentUser?.username || "", password: "", confirmation: "" });
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const ready = armed && form.password && form.confirmation.trim().toUpperCase() === "RESET HOMEII";
  const reset = async () => {
    if (!ready || !window.confirm(t("systemResetFinalConfirm"))) return;
    setBusy(true);
    setMessage("");
    try {
      const result = await api("/admin/system-reset", { method: "POST", body: JSON.stringify(form) });
      setMessage(`${t("systemResetComplete")} ${result.backup || ""}`);
      setForm({ username: currentUser?.username || "", password: "", confirmation: "" });
      setArmed(false);
      await refresh();
    } catch (error) {
      setMessage(error.message);
    } finally {
      setBusy(false);
    }
  };
  return <section className="system-reset-panel">
    <div className="panel-title"><div><span className="eyebrow">{t("adminOnly")}</span><h3>{t("systemReset")}</h3><p>{t("systemResetHelp")}</p></div><ShieldAlert /></div>
    <label className="reset-arm"><input type="checkbox" checked={armed} onChange={(event) => setArmed(event.target.checked)} /><span><strong>{t("systemResetAcknowledge")}</strong><small>{t("systemResetPreserves")}</small></span></label>
    {armed && <div className="reset-verification">
      <label>{t("adminUsername")}<input autoComplete="username" value={form.username} onChange={(event) => setForm({ ...form, username: event.target.value })} /></label>
      <label>{t("adminPassword")}<input type="password" autoComplete="current-password" value={form.password} onChange={(event) => setForm({ ...form, password: event.target.value })} /></label>
      <label>{t("resetPhraseLabel")}<input value={form.confirmation} onChange={(event) => setForm({ ...form, confirmation: event.target.value })} placeholder="RESET HOMEII" /></label>
      <button className="button danger" disabled={!ready || busy} onClick={reset}><Trash2 />{busy ? t("loading") : t("resetSystemNow")}</button>
    </div>}
    {message && <div className="reset-result">{message}</div>}
  </section>;
}

function SettingsDevices({ data, t, refresh }) {
  const [addOpen, setAddOpen] = useState(false);
  const [draft, setDraft] = useState({
    ip: "",
    mac: "",
    name: "",
    category: "",
    tags: [],
    scan_profile: "normal",
    critical: false,
  });
  const [result, setResult] = useState(null);
  const [preflight, setPreflight] = useState(null);
  const [busy, setBusy] = useState(false);
  const ipRef = useRef(null);
  const operationRef = useRef(false);
  useEffect(() => { if (addOpen && !busy) ipRef.current?.focus(); }, [addOpen, busy]);
  const [expanded, setExpanded] = useState({});
  const [edits, setEdits] = useState({});
  const [joinReport, setJoinReport] = useState(null);
  const [pendingEdits, setPendingEdits] = useState({});
  const [selected, setSelected] = useState([]);
  const [bulkDraft, setBulkDraft] = useState({ category: "__keep__", tags: [], tags_mode: "add", critical: "", pinned: "" });
  const [customLabel, setCustomLabel] = useState({ kind: "category", name: "", color: "#5da9ff" });
  const grouped = useMemo(() => {
    const groups = {};
    for (const device of data.devices || []) {
      if (device.ignored || device.quarantined || device.trashed_at) continue;
      const category = device.category || t("uncategorized");
      (groups[category] ||= []).push(device);
    }
    return groups;
  }, [data.devices, t]);
  const pending = (data.devices || []).filter((device) => device.status === "new" && !device.approved && !device.quarantined && !device.ignored);
  const runPreflight = async () => {
    if (operationRef.current) return;
    operationRef.current = true;
    setBusy(true);
    setResult(null);
    try {
      const checked = await api("/devices/preflight", { method: "POST", body: JSON.stringify({ ip: draft.ip, mac: draft.mac, name: draft.name }) });
      setPreflight(checked);
    } catch (error) {
      setResult({ ok: false, error: error.message, ip: draft.ip });
    } finally {
      operationRef.current = false;
      setBusy(false);
    }
  };
  const add = async () => {
    if (operationRef.current) return;
    operationRef.current = true;
    setBusy(true);
    setResult(null);
    try {
      // One request validates identity, pings and persists all options together.
      const saved = await api("/add_manual", { method: "POST", body: JSON.stringify(draft) });
      setResult({ ok: true, reachable: saved.device?.status === "online", ip: saved.device?.ip || draft.ip, name: draft.name || draft.ip });
      setDraft({ ip: "", mac: "", name: "", category: "", tags: [], scan_profile: "normal", critical: false });
      setCustomLabel({ kind: "category", name: "", color: "#5da9ff" });
      setPreflight(null);
      void refresh();
    } catch (error) {
      setResult({ ok: false, error: t(error.message), ip: draft.ip });
    } finally {
      operationRef.current = false;
      setBusy(false);
    }
  };
  const saveInline = async (device) => {
    const edit = edits[device.ip] || {};
    await query("/update", {
      ip: device.ip,
      name: edit.name ?? device.display_name ?? device.name ?? "",
      category: edit.category ?? device.category ?? "",
      tags: edit.tags ?? (device.tags || []).join(","),
      critical: edit.critical === undefined ? (device.critical ? 1 : 0) : (edit.critical ? 1 : 0),
      pinned: edit.pinned === undefined ? (device.pinned ? 1 : 0) : (edit.pinned ? 1 : 0),
    });
    await refresh();
  };
  const joinOne = async (device) => {
    try {
      const response = await api(`/accept/${encodeURIComponent(device.ip)}`);
      const edit = pendingEdits[device.ip] || {};
      if (response.ok) {
        await query("/update", {
          ip: device.ip,
          name: edit.name ?? device.display_name ?? device.name ?? "",
          category: edit.category ?? "",
          tags: edit.tags ?? (device.tags || []).join(","),
        });
        await api(`/ping_now/${encodeURIComponent(device.ip)}`);
      }
      setJoinReport({ accepted: response.ok ? [device.ip] : [], conflicts: [] });
    } catch (error) {
      setJoinReport({ accepted: [], conflicts: [{ ip: device.ip, error: error.message }] });
    }
    await refresh();
  };
  const joinAll = async () => {
    setJoinReport(await api("/accept_all"));
    await api("/scan?mode=accept_all");
    await refresh();
  };
  const toggleSelected = (ip) => setSelected((current) => current.includes(ip) ? current.filter((item) => item !== ip) : [...current, ip]);
  const toggleGroup = (devices) => {
    const ips = devices.map((device) => device.ip);
    const allSelected = ips.every((ip) => selected.includes(ip));
    setSelected((current) => allSelected ? current.filter((ip) => !ips.includes(ip)) : [...new Set([...current, ...ips])]);
  };
  const applyBulk = async () => {
    if (!selected.length) return;
    const payload = { ips: selected, tags: bulkDraft.tags, tags_mode: bulkDraft.tags_mode };
    if (bulkDraft.category !== "__keep__") payload.category = bulkDraft.category;
    if (bulkDraft.critical !== "") payload.critical = bulkDraft.critical === "1";
    if (bulkDraft.pinned !== "") payload.pinned = bulkDraft.pinned === "1";
    await api("/bulk_update", { method: "POST", body: JSON.stringify(payload) });
    setSelected([]);
    setBulkDraft({ category: "__keep__", tags: [], tags_mode: "add", critical: "", pinned: "" });
    await refresh();
  };
  const deleteSelected = async (ips = selected) => {
    if (!ips.length || !window.confirm(`${t("delete")} · ${ips.length}`)) return;
    await api("/admin/devices/delete", { method: "POST", body: JSON.stringify({ ips }) });
    setSelected((current) => current.filter((ip) => !ips.includes(ip)));
    await refresh();
  };
  const createCustomLabel = async () => {
    const name = customLabel.name.trim();
    if (!name) return;
    await api("/labels", { method: "POST", body: JSON.stringify({ ...customLabel, name, icon: customLabel.kind === "category" ? "boxes" : "tag" }) });
    setDraft((current) => customLabel.kind === "category" ? { ...current, category: name } : { ...current, tags: [...new Set([...current.tags, name])] });
    setCustomLabel({ ...customLabel, name: "" });
    await refresh();
  };
  return (
    <div className="settings-devices">
      <div className="settings-title">
        <Server />
        <div>
          <h2>{t("deviceSetup")}</h2>
          <p>{t("deviceSetupHelp")}</p>
        </div>
        <button className="button primary settings-title-action" onClick={() => { setAddOpen(true); setResult(null); setPreflight(null); }}><Plus />{t("addDevice")}</button>
      </div>
      {addOpen && <div className="modal-backdrop" onMouseDown={(event) => event.target === event.currentTarget && !busy && setAddOpen(false)}>
      <form className="modal-card admin-form-modal device-onboarding-modal" role="dialog" aria-modal="true" aria-label={t("addDevice")} onSubmit={event => { event.preventDefault(); add(); }}>
        <button type="button" className="modal-close" disabled={busy} aria-label={t("close")} onClick={() => setAddOpen(false)}><X /></button>
        <span className="eyebrow">{t("manualDevice")}</span><h1>{t("addDevice")}</h1>
        <p className="modal-intro">{t("rapidAddHelp")}</p>
        {result && <div className={`device-add-result ${result.ok ? "healthy" : "failed"}`} role={result.ok ? "status" : "alert"}>
          {result.ok ? <CheckCircle2 /> : <AlertTriangle />}<div><strong>{result.name || result.ip}</strong><p>{result.ok ? t(result.reachable ? "rapidAddOnline" : "rapidAddOffline") : result.error}</p></div>
        </div>}
        <fieldset disabled={busy} className="device-entry-card manual-fields">
        <div className="form-grid">
          <label>
            {t("ip")}
            <input
              autoFocus
              ref={ipRef}
              required
              dir="ltr"
              value={draft.ip}
              onChange={(e) => { setDraft({ ...draft, ip: e.target.value }); setPreflight(null); }}
              placeholder="192.168.1.50"
            />
          </label>
          <label>MAC
            <input value={draft.mac} onChange={(e) => { setDraft({ ...draft, mac: e.target.value }); setPreflight(null); }} placeholder="AA:BB:CC:DD:EE:FF" />
          </label>
          <label>
            {t("name")}
            <input
              value={draft.name}
              onChange={(e) => { setDraft({ ...draft, name: e.target.value }); setPreflight(null); }}
              placeholder={t("optionalName")}
            />
          </label>
          <label>
            {t("category")}
            <select
              value={draft.category}
              onChange={(e) => setDraft({ ...draft, category: e.target.value })}
            >
              <option value="">{t("uncategorized")}</option>
              {(data.labels?.categories || []).map((item) => (
                <option value={item.name} key={item.name}>
                  {item.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            {t("scanProfile")}
            <select
              value={draft.scan_profile}
              onChange={(e) =>
                setDraft({ ...draft, scan_profile: e.target.value })
              }
            >
              <option value="slow">{t("slow")}</option>
              <option value="normal">{t("normal")}</option>
              <option value="fast">{t("fast")}</option>
            </select>
          </label>
        </div>
        <div className="device-tag-library onboarding-tags">
          {(data.labels?.tags || []).map((item) => <button type="button" key={item.name} className={draft.tags.includes(item.name) ? "selected" : ""} style={{ "--tag-color": item.color }} onClick={() => setDraft({ ...draft, tags: draft.tags.includes(item.name) ? draft.tags.filter((tag) => tag !== item.name) : [...draft.tags, item.name] })}><i />{item.name}</button>)}
        </div>
        <div className="device-new-tag onboarding-custom-label">
          <select value={customLabel.kind} onChange={(e) => setCustomLabel({ ...customLabel, kind: e.target.value })}><option value="category">{t("category")}</option><option value="tag">{t("tags")}</option></select>
          <input value={customLabel.name} onChange={(e) => setCustomLabel({ ...customLabel, name: e.target.value })} placeholder={t("newLabel")} />
          <input type="color" value={customLabel.color} onChange={(e) => setCustomLabel({ ...customLabel, color: e.target.value })} />
          <button type="button" className="button" disabled={!customLabel.name.trim()} onClick={createCustomLabel}><Plus />{t("add")}</button>
        </div>
        <button
          type="button"
          className={`setting-toggle ${draft.critical ? "active" : ""}`}
          onClick={() => setDraft({ ...draft, critical: !draft.critical })}
        >
          <span />
          <div>
            <strong>{t("critical")}</strong>
            <small>{t("criticalDeviceHelp")}</small>
          </div>
        </button>
        {preflight && <div className={`device-add-result ${preflight.reachable ? "healthy" : "failed"}`}><Radar /><div><strong>{preflight.reachable ? t("deviceReachable") : t("deviceNotReachable")}</strong><span>{preflight.mac || "MAC —"} · {preflight.vendor || "—"}</span>{preflight.conflicts?.map((item) => <small key={item.ip}>{item.ip} · {item.reasons.join(", ")}</small>)}</div></div>}
        <div className="modal-actions"><button type="button" className="button" disabled={busy} onClick={() => setAddOpen(false)}>{t("cancel")}</button><button type="button" className="button" disabled={busy || !draft.ip.trim()} onClick={runPreflight}><Radar />{t("ping")}</button><button type="submit" className="button primary" disabled={busy || !draft.ip.trim()}>{busy ? <RefreshCw className="spin" /> : <Plus />}{t("addAndMonitor")}</button></div>
        </fieldset>
      </form></div>}
      {result && !addOpen && (
        <div
          className={`device-add-result ${result.ok ? "healthy" : "failed"}`}
        >
          {result.ok ? <CheckCircle2 /> : <AlertTriangle />}
          <div>
            <strong>
              {result.ok ? t(result.reachable ? "rapidAddOnline" : "rapidAddOffline") : t("manualDeviceFailed")}
            </strong>
            <span>
              {result.name || result.error} · {result.ip}
            </span>
          </div>
        </div>
      )}
      {pending.length > 0 && <section className="settings-pending-devices">
        <div className="panel-title"><div><h3>{t("newDevices")}</h3><small>{pending.length}</small></div><button className="button primary" onClick={joinAll}>{t("acceptAllNew")}</button></div>
        {pending.map((device) => { const edit = pendingEdits[device.ip] || {}; return <article className="pending-device-editor" key={device.ip}><StatusDot status="new"/><div><strong>{device.display_name || device.name || device.ip}</strong><small>{device.ip} · {device.mac || "—"}</small></div><input value={edit.name ?? device.display_name ?? device.name ?? ""} onChange={(e) => setPendingEdits({ ...pendingEdits, [device.ip]: { ...edit, name: e.target.value } })} placeholder={t("name")}/><select value={edit.category ?? ""} onChange={(e) => setPendingEdits({ ...pendingEdits, [device.ip]: { ...edit, category: e.target.value } })}><option value="">{t("uncategorized")}</option>{(data.labels?.categories || []).map((item) => <option key={item.name} value={item.name}>{item.name}</option>)}</select><input value={edit.tags ?? (device.tags || []).join(", ")} onChange={(e) => setPendingEdits({ ...pendingEdits, [device.ip]: { ...edit, tags: e.target.value } })} placeholder={t("tags")}/><button className="button primary" onClick={() => joinOne(device)}><CheckCircle2 />{t("save")} · {t("accept")}</button></article>})}
        {joinReport && <div className={joinReport.conflicts?.length ? "error-banner" : "success-banner"}>{joinReport.accepted?.length || 0} {t("accepted")} · {joinReport.conflicts?.length || 0} {t("duplicates")}</div>}
      </section>}
      <section className="settings-device-groups">
        <div className="panel-title">
          <h3>{t("devices")}</h3>
          <div className="settings-device-bulk"><span>{data.devices?.length || 0}</span><button className="button danger" disabled={!selected.length} onClick={() => deleteSelected()}><Trash2 />{t("delete")} ({selected.length})</button></div>
        </div>
        {selected.length > 0 && <div className="bulk-device-editor">
          <strong>{selected.length} {t("selectedDevices")}</strong>
          <label>{t("category")}<select value={bulkDraft.category} onChange={(e) => setBulkDraft({ ...bulkDraft, category: e.target.value })}><option value="__keep__">{t("keepExisting")}</option><option value="">{t("uncategorized")}</option>{(data.labels?.categories || []).map((item) => <option key={item.name} value={item.name}>{item.name}</option>)}</select></label>
          <label>{t("critical")}<select value={bulkDraft.critical} onChange={(e) => setBulkDraft({ ...bulkDraft, critical: e.target.value })}><option value="">{t("keepExisting")}</option><option value="1">{t("yes")}</option><option value="0">{t("no")}</option></select></label>
          <label>{t("pinned")}<select value={bulkDraft.pinned} onChange={(e) => setBulkDraft({ ...bulkDraft, pinned: e.target.value })}><option value="">{t("keepExisting")}</option><option value="1">{t("yes")}</option><option value="0">{t("no")}</option></select></label>
          <label>{t("tagUpdateMode")}<select value={bulkDraft.tags_mode} onChange={(e) => setBulkDraft({ ...bulkDraft, tags_mode: e.target.value })}><option value="add">{t("addTags")}</option><option value="replace">{t("replaceTags")}</option></select></label>
          <div className="bulk-tag-picker">{(data.labels?.tags || []).map((item) => <button type="button" key={item.name} className={bulkDraft.tags.includes(item.name) ? "selected" : ""} style={{ "--tag-color": item.color }} onClick={() => setBulkDraft({ ...bulkDraft, tags: bulkDraft.tags.includes(item.name) ? bulkDraft.tags.filter((tag) => tag !== item.name) : [...bulkDraft.tags, item.name] })}><i/>{item.name}</button>)}</div>
          <button className="button primary" onClick={applyBulk}><CheckCircle2 />{t("applyChanges")}</button>
        </div>}
        {Object.entries(grouped).sort(([a], [b]) => a.localeCompare(b)).map(([category, devices]) => <div className="settings-device-group" key={category}>
          <div className="settings-device-group-head"><label><input type="checkbox" checked={devices.every((device) => selected.includes(device.ip))} onChange={() => toggleGroup(devices)} /><Boxes /> <strong>{category}</strong></label><button type="button" onClick={() => setExpanded({ ...expanded, [category]: !expanded[category] })}><span>{devices.filter((item) => item.status === "online").length}/{devices.length}</span><ChevronLeft className={expanded[category] ? "expanded" : ""}/></button></div>
          {expanded[category] && <div className="settings-device-rows">{devices.map((device) => { const edit = edits[device.ip] || {}; return <article key={device.ip}><input type="checkbox" checked={selected.includes(device.ip)} onChange={() => toggleSelected(device.ip)} aria-label={`${t("select")} ${device.ip}`}/><StatusDot status={device.status}/><input value={edit.name ?? device.display_name ?? device.name ?? ""} onChange={(e) => setEdits({ ...edits, [device.ip]: { ...edit, name: e.target.value } })}/><code>{device.ip}</code><select value={edit.category ?? device.category ?? ""} onChange={(e) => setEdits({ ...edits, [device.ip]: { ...edit, category: e.target.value } })}><option value="">{t("uncategorized")}</option>{(data.labels?.categories || []).map((item) => <option key={item.name}>{item.name}</option>)}</select><input value={edit.tags ?? (device.tags || []).join(", ")} onChange={(e) => setEdits({ ...edits, [device.ip]: { ...edit, tags: e.target.value } })} placeholder={t("tags")}/><button className="button" onClick={() => saveInline(device)}>{t("save")}</button><button className="icon-button" onClick={() => location.hash = `#/devices/${encodeURIComponent(device.ip)}`}><ArrowUpRight /></button><button className="icon-button danger" onClick={() => deleteSelected([device.ip])}><Trash2 /></button></article>})}</div>}
        </div>)}
      </section>
    </div>
  );
}

function SettingsPage({
  data,
  connectionFailed = false,
  health = "unknown",
  lastSync = 0,
  initialSection = "general",
  t,
  language,
  refresh,
  enableNotifications,
  currentUser,
  onExit,
}) {
  const settings = data.settings || {};
  const formDirty = useRef(false);
  const networksDirty = useRef(false);
  const [form, setFormState] = useState({
    language: settings.language || language,
    theme: settings.theme === "navy" ? "granite" : settings.theme || "granite",
    auto_refresh: settings.auto_refresh || "30",
    history_retention_days: settings.history_retention_days || "30",
    alert_profile: settings.alert_profile || "normal",
    auto_restore_quarantined: settings.auto_restore_quarantined || "1",
    default_view: settings.default_view || "table",
    dashboard_style: settings.dashboard_style || "advanced",
    status_animation: settings.status_animation || "blink",
    discovery_mode: data.settingsPayload?.discovery_mode || "auto_manual",
    discovery_protocols: data.settingsPayload?.discovery_protocols || [
      "ping",
      "arp",
      "dns",
      "special",
      "vendor",
    ],
  });
  const setForm = next => { formDirty.current = true; setFormState(next); };
  const [section, setSection] = useState(initialSection || "general");
  const [saving, setSaving] = useState(false);
  const [transfer, setTransfer] = useState({ type: "", message: "" });
  const [reconcile, setReconcile] = useState(null);
  const [networksText, setNetworksText] = useState("");
  const importRef = useRef(null);
  const kumaImportRef = useRef(null);
  const [kumaImport, setKumaImport] = useState({ file: null, plan: null, busy: false });
  useEffect(
    () => {
      if (formDirty.current) return;
      setFormState((f) => ({
        ...f,
        language: settings.language || f.language,
        theme: settings.theme || f.theme,
        auto_refresh: settings.auto_refresh || f.auto_refresh,
        history_retention_days:
          settings.history_retention_days || f.history_retention_days,
        alert_profile: settings.alert_profile || f.alert_profile,
        auto_restore_quarantined:
          settings.auto_restore_quarantined || f.auto_restore_quarantined,
        default_view: settings.default_view || f.default_view,
        dashboard_style: settings.dashboard_style || f.dashboard_style,
        status_animation: settings.status_animation || f.status_animation,
        discovery_mode:
          data.settingsPayload?.discovery_mode || f.discovery_mode,
        discovery_protocols:
          data.settingsPayload?.discovery_protocols || f.discovery_protocols,
      }));
    },
    [
      data.settings,
      data.settingsPayload?.discovery_mode,
      data.settingsPayload?.discovery_protocols,
    ],
  );
  useEffect(
    () => {
      if (networksDirty.current) return;
      setNetworksText(
        (data.settingsPayload?.networks || data.status?.networks || []).join(
          "\n",
        ),
      );
    },
    [data.settingsPayload?.networks, data.status?.networks],
  );
  const saveForm = async (next = form) => {
    if (saving) return;
    setSaving(true);
    try {
      await api("/save_settings", {
        method: "POST",
        body: JSON.stringify({ ...settings, ...next, networks: data.settingsPayload?.networks || data.status?.networks || [], network_names: data.settingsPayload?.network_names || {} }),
      });
      formDirty.current = false;
      setTransfer({ type: "success", message: t("settingsSaved") });
      await refresh();
    } catch (error) { setTransfer({ type: "error", message: error.message }); }
    finally { setSaving(false); }
  };
  const save = () => saveForm(form);
  const saveNetworks = async () => {
    if (saving) return;
    setSaving(true);
    try {
      await api("/save_networks", { method: "POST", body: JSON.stringify({ networks: networksText, network_names: data.settingsPayload?.network_names || {} }) });
      networksDirty.current = false;
      await refresh();
      setTransfer({ type: "success", message: t("networksSaved") });
    } catch (error) { setTransfer({ type: "error", message: error.message }); }
    finally { setSaving(false); }
  };
  const runReconciliation = async () => {
    if (!window.confirm(t("reconcileConfirm"))) return;
    setReconcile({ running: true });
    try {
      await api("/admin/reconcile-inventory", { method: "POST" });
      const poll = async () => {
        const result = await api("/admin/reconcile-inventory");
        const state = result.reconciliation || {};
        setReconcile(state);
        if (state.running) setTimeout(poll, 1500);
        else await refresh();
      };
      setTimeout(poll, 1000);
    } catch (error) {
      setReconcile({ running: false, error: error.message });
    }
  };
  const importFile = async (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    const kind = file.name.toLowerCase().endsWith(".csv")
      ? "devices"
      : "settings";
    const body = new FormData();
    body.append("file", file);
    try {
      const result = await api(`/import/${kind}`, { method: "POST", body });
      await refresh();
      setTransfer({
        type: "success",
        message:
          kind === "devices"
            ? `${t("imported")} ${result.imported || 0}`
            : t("settingsImported"),
      });
    } catch (error) {
      setTransfer({ type: "error", message: error.message });
    } finally {
      event.target.value = "";
    }
  };
  const previewKumaImport = async (event) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    const body = new FormData();
    body.append("file", file);
    setKumaImport({ file, plan: null, busy: true });
    try {
      const plan = await api("/import/uptime-kuma", { method: "POST", body });
      setKumaImport({ file, plan, busy: false });
    } catch (error) {
      setKumaImport({ file: null, plan: null, busy: false });
      setTransfer({ type: "error", message: error.message });
    }
  };
  const commitKumaImport = async () => {
    if (!kumaImport.file) return;
    const body = new FormData();
    body.append("file", kumaImport.file);
    setKumaImport((current) => ({ ...current, busy: true }));
    try {
      const result = await api("/import/uptime-kuma?commit=true", { method: "POST", body });
      await refresh();
      setTransfer({ type: "success", message: `${t("kumaImportComplete")} ${result.imported || 0}` });
      setKumaImport({ file: null, plan: null, busy: false });
    } catch (error) {
      setKumaImport((current) => ({ ...current, busy: false }));
      setTransfer({ type: "error", message: error.message });
    }
  };
  const sections = [
    ["general", SlidersHorizontal],
    ["devices", Server],
    ["labels", Tag],
    ["appearance", Eye],
    ["discovery", Radar],
    ["networks", Network],
    ["notification", Bell],
    ["operationsManagement", ShieldAlert],
    ["users", Users],
    ["auditLog", History],
    ["system", Database],
    ["dataManagement", FileJson],
  ];
  useEffect(() => {
    setSection(sections.some(([key]) => key === initialSection) ? initialSection : "general");
  }, [initialSection]);
  const deferredSaveSections = new Set(["general", "appearance", "discovery"]);
  return (
    <div className="settings-workspace">
      <aside className="settings-sidebar">
        <div className="settings-brand">
          <Logo />
          <button className="settings-exit" onClick={onExit}>
            <ChevronLeft />
            <span>{t("backToApplication")}</span>
          </button>
        </div>
        <nav className="settings-nav">
          {sections.map(([key, Icon]) => (
            <button
              className={section === key ? "active" : ""}
              onClick={() => { setSection(key); location.hash = `#/settings/${key}`; }}
              aria-current={section === key ? "page" : undefined}
              key={key}
            >
              <Icon />
              <span>{t(key)}</span>
              <ChevronLeft />
            </button>
          ))}
        </nav>
        <div className="settings-version">
          <span className={health !== "live" ? "status-dot offline" : "live-dot"} />
          <div>
            <strong>{t(`health_${health}`)}</strong>
            <small>v{data.status?.version}</small>
          </div>
        </div>
      </aside>
      <main className="settings-main">
        <HealthStrip health={health} lastSync={lastSync} t={t} language={language} />
        <div className="settings-workspace-heading">
          <div>
            <h1>{t("settings")}</h1>
          </div>
          <button className="icon-button settings-mobile-exit" onClick={onExit}>
            <X />
          </button>
        </div>
        {transfer.message && (
          <div
            className={
              transfer.type === "error" ? "error-banner" : "success-banner"
            }
          >
            {transfer.type === "error" ? <AlertTriangle /> : <CheckCircle2 />}
            {transfer.message}
            <button onClick={() => setTransfer({ type: "", message: "" })}>
              <X />
            </button>
          </div>
        )}
        <section
          className={`settings-content settings-surface section-${section}`}
        >
          {section === "auditLog" && <AuditLog t={t} language={language} />}
          {section === "general" && (
            <>
              <div className="settings-title">
                <SlidersHorizontal />
                <div>
                  <h2>{t("general")}</h2>
                  <p>{t("generalHelp")}</p>
                </div>
              </div>
              <div className="form-grid">
                <label>
                  {t("autoRefresh")}
                  <input
                    type="number"
                    min="10"
                    max="3600"
                    value={form.auto_refresh}
                    onChange={(e) =>
                      setForm({ ...form, auto_refresh: e.target.value })
                    }
                  />
                  <small>10–3600 {t("seconds")}</small>
                </label>
                <label>
                  {t("historyDays")}
                  <input
                    type="number"
                    min="1"
                    max="365"
                    value={form.history_retention_days}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        history_retention_days: e.target.value,
                      })
                    }
                  />
                  <small>1–365 {t("days")}</small>
                </label>
              </div>
            </>
          )}
          {section === "devices" && (
            <SettingsDevices data={data} t={t} refresh={refresh} />
          )}
          {section === "labels" && (
            <LabelManager data={data} t={t} refresh={refresh} />
          )}
          {section === "appearance" && (
            <>
              <div className="settings-title">
                <Eye />
                <div>
                  <h2>{t("appearance")}</h2>
                  <p>
                    {t("language")} · {t("theme")}
                  </p>
                </div>
              </div>
              <div className="choice-grid">
                <button
                  className={form.language === "he" ? "selected" : ""}
                  onClick={() => {
                    const next = { ...form, language: "he" };
                    setForm(next);
                    saveForm(next);
                  }}
                >
                  <Languages />
                  <strong>עברית</strong>
                  <span>RTL</span>
                </button>
                <button
                  className={form.language === "en" ? "selected" : ""}
                  onClick={() => {
                    const next = { ...form, language: "en" };
                    setForm(next);
                    saveForm(next);
                  }}
                >
                  <Languages />
                  <strong>English</strong>
                  <span>LTR</span>
                </button>
                <button
                  className={
                    ["granite", "dark", "navy"].includes(form.theme) ? "selected" : ""
                  }
                  onClick={() => {
                    const next = { ...form, theme: "granite" };
                    setForm(next);
                    document.documentElement.dataset.theme = "granite";
                    saveForm(next);
                  }}
                >
                  <MonitorUp />
                  <strong>{t("granite")}</strong>
                  <span>Obsidian</span>
                </button>
                <button
                  className={form.theme === "light" ? "selected" : ""}
                  onClick={() => {
                    const next = { ...form, theme: "light" };
                    setForm(next);
                    document.documentElement.dataset.theme = "light";
                    saveForm(next);
                  }}
                >
                  <MonitorUp />
                  <strong>{t("light")}</strong>
                  <span>Porcelain</span>
                </button>
              </div>
            </>
          )}
          {section === "discovery" && (
            <>
              <div className="settings-title">
                <Radar />
                <div>
                  <h2>{t("discovery")}</h2>
                  <p>{t("discoveryHelp")}</p>
                </div>
              </div>
              <div className="form-grid">
                <label>
                  {t("discoveryMode")}
                  <select
                    value={form.discovery_mode}
                    onChange={(e) =>
                      setForm({ ...form, discovery_mode: e.target.value })
                    }
                  >
                    <option value="auto_manual">{t("autoManual")}</option>
                    <option value="auto_only">{t("autoOnly")}</option>
                    <option value="manual_only">{t("manualOnly")}</option>
                  </select>
                  <small>{t("discoveryModeHelp")}</small>
                </label>
              </div>
              <div className="protocol-grid">
                {["ping", "arp", "dns", "special", "vendor"].map((protocol) => (
                  <button
                    type="button"
                    className={
                      (form.discovery_protocols || []).includes(protocol)
                        ? "active"
                        : ""
                    }
                    onClick={() =>
                      setForm({
                        ...form,
                        discovery_protocols: (
                          form.discovery_protocols || []
                        ).includes(protocol)
                          ? form.discovery_protocols.filter(
                              (item) => item !== protocol,
                            )
                          : [...(form.discovery_protocols || []), protocol],
                      })
                    }
                    key={protocol}
                  >
                    <span />
                    <div>
                      <strong>{t(`protocol_${protocol}`)}</strong>
                      <small>{t(`protocol_${protocol}_help`)}</small>
                    </div>
                  </button>
                ))}
              </div>
              <div className="admin-reconcile-card">
                <div className="admin-reconcile-head">
                  <ShieldAlert />
                  <div>
                    <span className="eyebrow">{t("adminOnly")}</span>
                    <h3>{t("reconcileTitle")}</h3>
                    <p>{t("reconcileHelp")}</p>
                  </div>
                </div>
                <button
                  type="button"
                  className={`setting-toggle ${form.auto_restore_quarantined === "1" ? "active" : ""}`}
                  onClick={() =>
                    setForm({
                      ...form,
                      auto_restore_quarantined:
                        form.auto_restore_quarantined === "1" ? "0" : "1",
                    })
                  }
                >
                  <span />
                  <div>
                    <strong>{t("autoRestore")}</strong>
                    <small>{t("autoRestoreHelp")}</small>
                  </div>
                </button>
                {reconcile && (
                  <div
                    className={`reconcile-status ${reconcile.error ? "failed" : reconcile.running ? "running" : "complete"}`}
                  >
                    {reconcile.running ? (
                      <>
                        <RefreshCw className="spin" />
                        <strong>{t("reconcileRunning")}</strong>
                      </>
                    ) : reconcile.error ? (
                      <>
                        <AlertTriangle />
                        <strong>{reconcile.error}</strong>
                      </>
                    ) : (
                      <>
                        <CheckCircle2 />
                        <div>
                          <strong>{t("reconcileComplete")}</strong>
                          <span>
                            {reconcile.online || 0} {t("online")} ·{" "}
                            {reconcile.quarantined || 0} {t("quarantined")} ·{" "}
                            {reconcile.restored || 0} {t("restored")}
                          </span>
                        </div>
                      </>
                    )}
                  </div>
                )}
                <button
                  type="button"
                  className="button danger"
                  disabled={reconcile?.running}
                  onClick={runReconciliation}
                >
                  <Radar />
                  {reconcile?.running ? t("scanning") : t("runReconcile")}
                </button>
              </div>
            </>
          )}{" "}
          {section === "networks" && (
            <>
              <div className="settings-title">
                <Network />
                <div>
                  <h2>{t("networks")}</h2>
                  <p>{t("networksHelp")}</p>
                </div>
              </div>
              <label className="notes-field">
                {t("networkRanges")}
                <textarea
                  value={networksText}
                  onChange={(e) => { networksDirty.current = true; setNetworksText(e.target.value); }}
                  placeholder={"192.168.1.0/24\n10.0.0.0/24"}
                />
                <small>{t("oneNetworkPerLine")}</small>
              </label>
              <div className="settings-actions inline">
                <button className="button primary" onClick={saveNetworks}>
                  {t("saveNetworks")}
                </button>
              </div>
              <div className="network-list">
                {(
                  data.settingsPayload?.networks ||
                  data.status?.networks ||
                  []
                ).map((network, index) => (
                  <div key={network}>
                    <span className="icon-box">
                      <Network />
                    </span>
                    <div>
                      <strong>
                        {data.settingsPayload?.network_names?.[network] ||
                          `${t("network")} ${index + 1}`}
                      </strong>
                      <code>{network}</code>
                    </div>
                    <span className="healthy-label">{t("monitorLive")}</span>
                  </div>
                ))}
              </div>
            </>
          )}
          {section === "notification" && (
            <NotificationManagement t={t} enableNotifications={enableNotifications} />
          )}
          {section === "operationsManagement" && (
            <OperationsManagement t={t} refresh={refresh} />
          )}
          {section === "users" && (
            <UserManagement t={t} currentUser={currentUser} />
          )}
          {section === "system" && (
            <>
              <div className="settings-title">
                <DatabaseIcon />
                <div>
                  <h2>{t("system")}</h2>
                  <p>{t("systemWorkers")}</p>
                </div>
              </div>
              <dl className="system-dl">
                <div>
                  <dt>{t("version")}</dt>
                  <dd>{data.status?.version}</dd>
                </div>
                <div>
                  <dt>{t("database")}</dt>
                  <dd
                    className={
                      data.status?.db_ok ? "healthy-label" : "danger-text"
                    }
                  >
                    {data.status?.db_ok ? t("ready") : t("unavailable")}
                  </dd>
                </div>
                <div>
                  <dt>{t("networks")}</dt>
                  <dd>{data.status?.networks?.length || 0}</dd>
                </div>
                <div>
                  <dt>PWA</dt>
                  <dd>
                    {"serviceWorker" in navigator
                      ? t("ready")
                      : t("unavailable")}
                  </dd>
                </div>
              </dl>
              <div className="worker-grid">{Object.entries(data.status?.workers || {}).map(([name, worker]) => <article key={name}><strong>{t(`worker_${name}`)}</strong><span className={`state-chip ${worker.alive && !worker.last_error && !(data.status?.stale_workers || []).includes(name) ? "state-online" : "state-offline"}`}>{t(worker.alive && !worker.last_error && !(data.status?.stale_workers || []).includes(name) ? "active" : "unavailable")}</span><small>{t("lastCycle")}: {worker.last_cycle ? new Date(worker.last_cycle * 1000).toLocaleString(language === "he" ? "he-IL" : "en-GB") : "—"}</small><small>{worker.cycle_count || 0} {t("cycles")}</small>{worker.last_error && <p>{worker.last_error}</p>}</article>)}</div>
            </>
          )}
          {section === "dataManagement" && (
            <>
              <div className="settings-title">
                <FileJson />
                <div>
                  <h2>{t("dataManagement")}</h2>
                  <p>{t("dataManagementHelp")}</p>
                </div>
              </div>
              <div className="transfer-grid">
                <a
                  className="transfer-card"
                  href="./api/export/devices.csv"
                  download
                >
                  <FileSpreadsheet />
                  <div>
                    <strong>{t("exportDevices")}</strong>
                    <span>CSV · Excel</span>
                  </div>
                  <Download />
                </a>
                <a
                  className="transfer-card"
                  href="./api/export/settings.json"
                  download
                >
                  <FileJson />
                  <div>
                    <strong>{t("exportSettings")}</strong>
                    <span>JSON</span>
                  </div>
                  <Download />
                </a>
                <button
                  className="transfer-card"
                  onClick={() => importRef.current?.click()}
                >
                  <Upload />
                  <div>
                    <strong>{t("importData")}</strong>
                    <span>CSV / JSON</span>
                  </div>
                  <ArrowUpRight />
                </button>
                <input
                  ref={importRef}
                  className="visually-hidden"
                  type="file"
                  accept=".csv,.json,text/csv,application/json"
                  onChange={importFile}
                />
                <button
                  className="transfer-card"
                  onClick={() => kumaImportRef.current?.click()}
                  disabled={kumaImport.busy}
                >
                  <Activity />
                  <div>
                    <strong>{t("importUptimeKuma")}</strong>
                    <span>{t("importUptimeKumaHelp")}</span>
                  </div>
                  <Upload />
                </button>
                <input
                  ref={kumaImportRef}
                  className="visually-hidden"
                  type="file"
                  accept=".json,application/json"
                  onChange={previewKumaImport}
                />
              </div>
              {kumaImport.plan && (
                <div className="kuma-import-preview">
                  <div>
                    <span className="eyebrow">{t("importPreview")}</span>
                    <h3>{kumaImport.file?.name}</h3>
                    <p>{t("kumaImportSafety")}</p>
                  </div>
                  <div className="kuma-import-stats">
                    <span><strong>{kumaImport.plan.summary.new_devices}</strong>{t("newDevices")}</span>
                    <span><strong>{kumaImport.plan.summary.existing_devices}</strong>{t("existingSkipped")}</span>
                    <span><strong>{kumaImport.plan.summary.duplicates}</strong>{t("duplicatesMerged")}</span>
                    <span><strong>{kumaImport.plan.summary.skipped_monitors}</strong>{t("unsupportedSkipped")}</span>
                  </div>
                  <div className="settings-actions inline">
                    <button className="button primary" onClick={commitKumaImport} disabled={kumaImport.busy || !kumaImport.plan.summary.new_devices}>
                      {kumaImport.busy ? t("loading") : t("confirmImport")}
                    </button>
                    <button className="button" onClick={() => setKumaImport({ file: null, plan: null, busy: false })}>{t("cancel")}</button>
                  </div>
                </div>
              )}
              <BackupManagement t={t} />
              <SystemReset t={t} currentUser={currentUser} refresh={refresh} />
            </>
          )}
          {deferredSaveSections.has(section) && (
            <div className="settings-actions settings-savebar">
              <button className="button primary" onClick={save} disabled={saving}>
                {t("save")}
              </button>
            </div>
          )}
        </section>
      </main>
    </div>
  );
}

function DatabaseIcon() {
  return (
    <div className="db-icon">
      <span />
      <span />
      <span />
    </div>
  );
}

export default function App() {
  const [route, setRoute, routeDetail] = useRoute();
  const [data, setData] = useState({});
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState("");
  const [menuOpen, setMenuOpen] = useState(false);
  const [auth, setAuth] = useState({
    loading: true,
    authenticated: false,
    setup_required: false,
    user: null,
  });
  const notificationReady = useRef(false);
  const refreshInFlight = useRef(false);
  const latestRefresh = useRef(null);
  const [lastSync, setLastSync] = useState(0);
  const [clock, setClock] = useState(() => Date.now() / 1000);
  const [connectionFailed, setConnectionFailed] = useState(false);
  const audioContext = useRef(null);
  const knownOfflineAlerts = useRef(null);
  const [alertSound, setAlertSound] = useState(
    () => localStorage.getItem("homeii-alert-sound") !== "off",
  );
  const [offlineToast, setOfflineToast] = useState(null);
  const [motionEnabled, setMotionEnabled] = useState(() => localStorage.getItem("homeii-motion") !== "off");
  const [displayTheme, setDisplayTheme] = useState(
    () => localStorage.getItem("homeii-display-theme") || "",
  );
  const language = data.settings?.language || "he";
  const t = useMemo(() => translator(language), [language]);
  const showAlertNotifications = async (alerts = []) => {
    if (!("Notification" in window) || Notification.permission !== "granted")
      return;
    const open = alerts.filter((a) => a.status === "open");
    const ids = open.map((a) => String(a.id));
    const previous = JSON.parse(
      localStorage.getItem("homeii-notified-alerts") || "null",
    );
    localStorage.setItem("homeii-notified-alerts", JSON.stringify(ids));
    if (!notificationReady.current || !previous) {
      notificationReady.current = true;
      return;
    }
    const fresh = open.filter((a) => !previous.includes(String(a.id)));
    if (!fresh.length) return;
    const registration = await navigator.serviceWorker?.ready;
    fresh.slice(0, 3).forEach((alert) =>
      registration?.showNotification(alert.title || "HOMEii Network Alert", {
        body: alert.message || alert.ip || "",
        icon: "./icons/homeii-192.png",
        badge: "./icons/homeii-192.png",
        tag: `homeii-alert-${alert.id}`,
        data: { route: "#/alerts" },
      }),
    );
  };
  const enableNotifications = async () => {
    if (!("Notification" in window)) {
      setError(t("notificationsUnsupported"));
      return;
    }
    const permission = await Notification.requestPermission();
    if (permission === "granted") {
      notificationReady.current = true;
      setError("");
    } else setError(t("notificationsDenied"));
  };
  const loadAuth = async () => {
    try {
      const result = await api("/auth/session");
      setAuth({ ...result, loading: false });
      if (result.authenticated) {
        if (["viewer", "control"].includes(result.user?.role)) setRoute("viewer");
        await refresh(result.user);
      }
    } catch {
      setAuth({
        loading: false,
        authenticated: false,
        setup_required: false,
        user: null,
      });
    }
  };
  const refresh = async (sessionUser = auth.user) => {
    if (refreshInFlight.current) return;
    refreshInFlight.current = true;
    setLoading(true);
    try {
      setError("");
      const optionalApi = (path, fallback) => api(path).catch(() => fallback);
      const activeUser = sessionUser?.role ? sessionUser : auth.user;
      const limitedViewer = ["viewer", "control"].includes(activeUser?.role);
      const [
        status,
        devices,
        alerts,
        events,
        settingsPayload,
        viewer,
        labels,
      ] = await Promise.all([
        api("/status"),
        api("/devices"),
        api("/alerts?limit=100"),
        optionalApi("/events?limit=100", { events: data.events || [] }),
        optionalApi("/settings", data.settingsPayload || { settings: data.settings || {} }),
        api("/viewer/categories"),
        limitedViewer
          ? Promise.resolve(data.labels || { categories: [], tags: [] })
          : optionalApi("/labels", data.labels || { categories: [], tags: [] }),
      ]);
      const alertItems = alerts.alerts || [];
      setData({
        status,
        devices: (devices.devices || []).map((device) => ({
          ...device,
          availability_series: device.availability_series?.length ? device.availability_series : viewer.devices?.[String(device.ip || "").trim()]?.series || [],
          availability_24h: device.availability_24h ?? viewer.devices?.[String(device.ip || "").trim()]?.availability_24h,
          availability_source: device.availability_source ?? viewer.devices?.[String(device.ip || "").trim()]?.availability_source,
          availability_history_samples: device.availability_history_samples ?? viewer.devices?.[String(device.ip || "").trim()]?.history_samples ?? 0,
          offline_since: viewer.devices?.[String(device.ip || "").trim()]?.offline_since || 0,
        })),
        alerts: alertItems,
        events: events.events || [],
        settings: settingsPayload.settings || {},
        settingsPayload,
        viewer,
        labels,
      });
      setLastSync(Date.now() / 1000);
      setConnectionFailed(false);
      showAlertNotifications(alertItems).catch(() => { /* Notification delivery must not change monitoring health. */ });
    } catch (e) {
      setConnectionFailed(true);
      setData(current => ({ ...current, status: current.status ? { ...current.status, monitoring_stale: true } : null }));
      setError(e.message);
    } finally {
      refreshInFlight.current = false;
      setLoading(false);
    }
  };
  latestRefresh.current = refresh;
  useEffect(() => {
    const timer = setInterval(() => setClock(Date.now() / 1000), 5000);
    return () => clearInterval(timer);
  }, []);
  const health = monitoringHealth(data.status, lastSync, connectionFailed, clock, data.settings?.auto_refresh);
  useEffect(() => {
    loadAuth();
  }, []);
  useEffect(() => {
    const expired = () => {
      setData({}); setLastSync(0);
      setAuth({ loading: false, authenticated: false, setup_required: false, user: null });
    };
    addEventListener("homeii-session-expired", expired);
    return () => removeEventListener("homeii-session-expired", expired);
  }, []);
  useEffect(() => {
    if (!auth.authenticated) return;
    const interval =
      Math.max(10, Number(data.settings?.auto_refresh || 30)) * 1000;
    const id = setInterval(() => latestRefresh.current(), interval);
    return () => clearInterval(id);
  }, [auth.authenticated, data.settings?.auto_refresh]);
  useEffect(() => {
    if (!auth.authenticated) return;
    const stream = new EventSource("./api/stream");
    stream.addEventListener("update", () => latestRefresh.current());
    return () => stream.close();
  }, [auth.authenticated]);
  useEffect(() => {
    const unlock = () => {
      const AudioContext = window.AudioContext || window.webkitAudioContext;
      if (AudioContext && !audioContext.current)
        audioContext.current = new AudioContext();
      audioContext.current?.resume?.();
    };
    addEventListener("pointerdown", unlock, { once: true });
    return () => removeEventListener("pointerdown", unlock);
  }, []);
  useEffect(() => {
    if (!auth.authenticated || !data.status) return;
    const offlineAlerts = (data.alerts || []).filter(
      (alert) => alert.status === "open" && alert.title === "Device offline",
    );
    const currentIds = new Set(offlineAlerts.map((alert) => String(alert.id)));
    if (knownOfflineAlerts.current === null) {
      knownOfflineAlerts.current = currentIds;
      return;
    }
    const fresh = offlineAlerts.find(
      (alert) => !knownOfflineAlerts.current.has(String(alert.id)),
    );
    knownOfflineAlerts.current = currentIds;
    if (!fresh) return;
    const device = (data.devices || []).find((item) => item.ip === fresh.ip);
    setOfflineToast({
      id: fresh.id,
      name: device?.display_name || device?.name || fresh.ip,
      ip: fresh.ip,
      category: device?.category || t("uncategorized"),
      critical: Boolean(device?.critical),
      createdAt: fresh.created_at,
    });
    if (alertSound && audioContext.current) {
      const ctx = audioContext.current;
      const oscillator = ctx.createOscillator();
      const gain = ctx.createGain();
      oscillator.frequency.setValueAtTime(760, ctx.currentTime);
      oscillator.frequency.exponentialRampToValueAtTime(
        390,
        ctx.currentTime + 0.52,
      );
      gain.gain.setValueAtTime(0.0001, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.17, ctx.currentTime + 0.03);
      gain.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.58);
      oscillator.connect(gain).connect(ctx.destination);
      oscillator.start();
      oscillator.stop(ctx.currentTime + 0.6);
    }
  }, [auth.authenticated, alertSound, data.alerts, data.devices, t]);
  useEffect(() => {
    if (!offlineToast) return;
    const timer = setTimeout(() => setOfflineToast(null), 20000);
    return () => clearTimeout(timer);
  }, [offlineToast]);
  useEffect(() => {
    document.documentElement.lang = language;
    document.documentElement.dir = language === "he" ? "rtl" : "ltr";
    const selectedTheme = displayTheme || data.settings?.theme || "granite";
    document.documentElement.dataset.theme = selectedTheme === "navy" ? "granite" : selectedTheme;
    document.documentElement.dataset.motion = motionEnabled ? "on" : "off";
  }, [language, data.settings?.theme, displayTheme, motionEnabled]);
  if (auth.loading)
    return (
      <div className="loading-screen">
        <Logo />
        <div className="loader" />
      </div>
    );
  if (!auth.authenticated)
    return (
      <AuthScreen
        setupRequired={auth.setup_required}
        onAuthenticated={loadAuth}
      />
    );
  const role = auth.user?.role || "viewer";
  const edgeViewer =
    role === "control" ||
    (role === "viewer" && auth.user?.viewer_edge_to_edge);
  const pages = {
    dashboard: (
      <Dashboard key={auth.user?.id || auth.user?.username} data={data} t={t} setRoute={setRoute} language={language} currentUser={auth.user} health={health} />
    ),
    viewer: (
      <Viewer
        data={data}
        t={t}
        language={language}
        refresh={refresh}
        alertSound={alertSound}
        setAlertSound={setAlertSound}
        currentUser={auth.user}
        health={health}
      />
    ),
    devices: (
      <Devices
        data={data}
        t={t}
        language={language}
        refresh={refresh}
        role={role}
        setRoute={setRoute}
        initialFilter={routeDetail}
      />
    ),
    alerts: (
      <Alerts
        data={data}
        t={t}
        language={language}
        refresh={refresh}
        alertSound={alertSound}
        setAlertSound={setAlertSound}
        currentUser={auth.user}
      />
    ),
    history: <HistoryPage t={t} language={language} />,
    reports: <ReportsPage t={t} language={language} setRoute={setRoute} />,
    tools: <Tools data={data} t={t} initialTarget={routeDetail} />,
  };
  const allowed =
    {
      admin: navItems,
      user: navItems.filter(([key]) => !["tools", "settings"].includes(key)),
      viewer: navItems.filter(([key]) => key === "viewer"),
      control: navItems.filter(([key]) => key === "viewer"),
    }[role] || [];
  const effectiveRoute = allowed.some(([key]) => key === route)
    ? route
    : role === "viewer" || role === "control"
      ? "viewer"
      : allowed[0]?.[0];
  const logout = async () => {
    await api("/auth/logout", { method: "POST" });
    setData({});
    setAuth({
      loading: false,
      authenticated: false,
      setup_required: false,
      user: null,
    });
  };
  if (route === "settings" && role === "admin")
    return (
      <PageErrorBoundary key="settings">
      <SettingsPage
        data={data}
        connectionFailed={connectionFailed}
        health={health}
        lastSync={lastSync}
        initialSection={routeDetail}
        t={t}
        language={language}
        refresh={refresh}
        enableNotifications={enableNotifications}
        currentUser={auth.user}
        onExit={() => setRoute("dashboard")}
      />
      </PageErrorBoundary>
    );
  return (
    <div
      className={`app-shell role-${role} ${edgeViewer ? "edge-viewer" : ""}`}
    >
      {edgeViewer && (
        <div className="control-topbar">
          <Logo />
          <div className="control-account-actions">
            <div className="control-account-identity">
              <span>{(auth.user.display_name || auth.user.username).slice(0, 1).toUpperCase()}</span>
              <strong>{auth.user.display_name || auth.user.username}</strong>
            </div>
            <button
              className="control-theme-button"
              onClick={() => {
                const themes = ["granite", "light"];
                const current = displayTheme || data.settings?.theme || "granite";
                const next = themes[(themes.indexOf(current) + 1) % themes.length];
                localStorage.setItem("homeii-display-theme", next);
                setDisplayTheme(next);
              }}
              title={t("theme")}
              aria-label={t("theme")}
            >
              <Palette />
              <span>{t("theme")}</span>
            </button>
            <button
              className="control-logout-button"
              onClick={logout}
              title={t("switchUser")}
              aria-label={t("switchUser")}
            >
              <LogOut />
              <span>{t("switchUser")}</span>
            </button>
          </div>
        </div>
      )}
      <aside className={`aura-navigation ${menuOpen ? "open" : ""}`}>
        <button className="icon-button aura-menu-close" onClick={() => setMenuOpen(false)} aria-label={t("close")}><X /></button>
        <Logo />
        <details className="account-menu">
          <summary className="account-chip">
            <span>
              {(auth.user.display_name || auth.user.username)
                .slice(0, 1)
                .toUpperCase()}
            </span>
            <div>
              <strong>{auth.user.display_name || auth.user.username}</strong>
              <small>{t(`${role}Mode`)}</small>
            </div>
            <ChevronLeft />
          </summary>
          <div className="account-popover">
            <button onClick={logout}>
              <LogOut />
              <span>{t("logout")}</span>
            </button>
          </div>
        </details>
        <nav id="main-navigation" aria-label={t("mainNavigation")}>
          {allowed.map(([key, Icon]) => (
            <button
              key={key}
              className={route === key ? "active" : ""}
              aria-current={effectiveRoute === key ? "page" : undefined}
              title={t(key)}
              onClick={() => {
                setRoute(key);
                setMenuOpen(false);
              }}
            >
              <Icon />
              <span>{t(key)}</span>
              {key === "alerts" && (data.alerts || []).some(alert => alert.status === "open") && <b className="nav-count">{data.alerts.filter(alert => alert.status === "open").length}</b>}
              {route === key && <i />}
            </button>
          ))}
        </nav>
        <div className="sidebar-health">
          <span className={health !== "live" ? "status-dot offline" : "live-dot"} />
          <div>
            <strong>{t(`health_${health}`)}</strong>
            <small>{data.status?.version ? `v${data.status.version}` : "—"}</small>
          </div>
        </div>
      </aside>
      <div className="main-shell">
        <header>
          <button
            className="mobile-menu icon-button"
            aria-label={t("mainNavigation")}
            aria-expanded={menuOpen}
            aria-controls="main-navigation"
            onClick={() => setMenuOpen(!menuOpen)}
          >
            <Menu />
          </button>
          <div>
            <h2>
              {new Date().toLocaleDateString(
                language === "he" ? "he-IL" : "en-US",
                { weekday: "long", day: "numeric", month: "long" },
              )}
            </h2>
          </div>
          <div className="header-actions">
            <button className="button subtle" aria-label={t(motionEnabled ? "pauseMotion" : "resumeMotion")} title={t(motionEnabled ? "pauseMotion" : "resumeMotion")} onClick={() => { const next = !motionEnabled; setMotionEnabled(next); localStorage.setItem("homeii-motion", next ? "on" : "off"); }}>{motionEnabled ? <Pause /> : <Play />}</button>
            <button className="button subtle" onClick={refresh} disabled={loading} aria-label={t("refresh")}>
              <RefreshCw className={loading ? "spin" : ""} />
              <span>{t("refresh")}</span>
            </button>
            {role === "admin" && (
              <button
                className="button primary"
                aria-label={t("scanNow")}
                disabled={scanning || data.status?.scan?.running}
                onClick={async () => {
                  if (scanning) return;
                  setScanning(true);
                  try { await api("/scan?mode=manual"); await refresh(); }
                  catch (error) { setError(error.message); }
                  finally { setScanning(false); }
                }}
              >
                <Radar />
                <span>{t("scanNow")}</span>
              </button>
            )}
          </div>
        </header>
        <HealthStrip health={health} lastSync={lastSync} t={t} language={language} />
        {error && (
          <div className="error-banner">
            <AlertTriangle />
            {error}
            <button onClick={() => setError("")}>
              <X />
            </button>
          </div>
        )}
        <main>
          <PageErrorBoundary key={`${role}-${effectiveRoute}`}>
            {loading && !data.status ? (
              <div className="loading-screen">
                <Logo />
                <div className="loader" />
              </div>
            ) : (
              pages[effectiveRoute] || pages[allowed[0]?.[0]]
            )}
          </PageErrorBoundary>
        </main>
      </div>
      {offlineToast && (
        <aside
          className={`offline-toast ${offlineToast.critical ? "critical" : ""}`}
          role="alert"
          aria-live="assertive"
        >
          <div className="offline-toast-icon">
            <WifiOff />
          </div>
          <div>
            <span>{t("deviceDisconnected")}</span>
            <strong>{offlineToast.name}</strong>
            <p>
              {offlineToast.ip} · {offlineToast.category}
            </p>
            <small>
              {new Date(Number(offlineToast.createdAt) * 1000).toLocaleString(
                language === "he" ? "he-IL" : "en-US",
              )}
            </small>
          </div>
          <button
            className="icon-button"
            onClick={() => setOfflineToast(null)}
            aria-label={t("close")}
          >
            <X />
          </button>
        </aside>
      )}
      {menuOpen && (
        <button className="scrim" onClick={() => setMenuOpen(false)} />
      )}
    </div>
  );
}
