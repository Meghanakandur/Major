from __future__ import annotations

from dataclasses import asdict, is_dataclass
import pandas as pd
import streamlit as st

try:
    import plotly.express as px
except Exception:
    px = None

try:
    from config import (
        ALPHA_SYSTEM_RISK,
        APP_VERSION,
        BETA_CRITICALITY_EXPONENT,
        EPSS_THRESHOLD,
        GAMMA_CTRL_MAX,
        GAMMA_CTRL_MIN,
        LAMBDA_PERSISTENT,
        LAMBDA_TEMPORARY_CTI,
        OMEGA_CISA_KEV,
        OMEGA_EPSS_HIGH,
        PSI_INTERNET_FACING,
    )
except Exception:
    ALPHA_SYSTEM_RISK = 0.65
    APP_VERSION = "1.0.0"
    BETA_CRITICALITY_EXPONENT = 0.50
    EPSS_THRESHOLD = 0.20
    GAMMA_CTRL_MAX = 1.00
    GAMMA_CTRL_MIN = 0.30
    LAMBDA_PERSISTENT = 0.00
    LAMBDA_TEMPORARY_CTI = 0.05
    OMEGA_CISA_KEV = 1.8
    OMEGA_EPSS_HIGH = 1.5
    PSI_INTERNET_FACING = 1.4


def _extract_context(args, kwargs):
    db = kwargs.get("db") or kwargs.get("database") or kwargs.get("db_manager")
    summary = kwargs.get("summary") or kwargs.get("risk_summary") or kwargs.get("system_summary")
    data_source = kwargs.get("data_source") or kwargs.get("selected_source")

    for a in args:
        if a is None:
            continue
        if db is None and hasattr(a, "get_assets") and hasattr(a, "get_indicators"):
            db = a
        elif summary is None and hasattr(a, "asset_results"):
            summary = a
        elif data_source is None and isinstance(a, str):
            print("")
            data_source = a

    if data_source is None:
        data_source = st.session_state.get("data_source", "SIMULATED")
    if db is None:
        db = st.session_state.get("db")
        if db is None:
            try:
                from database import DatabaseManager
                db = DatabaseManager()
            except Exception:
                db = None

    if summary is None:
        summary = st.session_state.get("summary")
    if summary is None and db is not None:
        try:
            from main import evaluate_sme_system_risk
            summary = evaluate_sme_system_risk(db=db, data_source=data_source)
            st.session_state["summary"] = summary
        except Exception:
            summary = None

    return db, summary, data_source


def _to_dict_safe(obj) -> dict:
    if obj is None:
        return {}
    if isinstance(obj, dict):
        return obj
    if is_dataclass(obj) and not isinstance(obj, type):
        return asdict(obj)
    if hasattr(obj, "model_dump"):
        return obj.model_dump()
    if hasattr(obj, "__dict__"):
        return dict(vars(obj))
    return {}


def _records_to_df(rows) -> pd.DataFrame:
    if not rows:
        return pd.DataFrame()
    if isinstance(rows, pd.DataFrame):
        return rows
    dicts = [_to_dict_safe(r) for r in rows]
    return pd.DataFrame([d for d in dicts if d])


def _normalize_tier(tier_value, score: float | None = None) -> str:
    raw = getattr(tier_value, "value", str(tier_value or "")).strip().lower()
    if raw in ("critical", "crit", "severe"):
        return "Critical"
    if raw in ("high",):
        return "High"
    if raw in ("medium", "moderate", "med"):
        return "Medium"
    if raw in ("low",):
        return "Low"
    if score is not None:
        if score >= 75.0:
            return "Critical"
        if score >= 50.0:
            return "High"
        if score >= 25.0:
            return "Medium"
    return "Low"


def _asset_results_to_df(summary) -> pd.DataFrame:
    results = getattr(summary, "asset_results", None) or []
    rows = []
    for item in results:
        asset = getattr(item, "asset", item)
        score_raw = getattr(item, "risk_score_r_i", None)
        score = float(score_raw) if isinstance(score_raw, (int, float)) else None
        tier = _normalize_tier(getattr(item, "risk_tier", None), score=score)
        rows.append(
            {
                "asset_id": getattr(asset, "asset_id", ""),
                "asset_name": getattr(asset, "asset_name", str(asset)),
                "asset_type": str(getattr(asset, "asset_type", "Unknown")),
                "department": getattr(asset, "owner_department", "Unknown"),
                "ip_host": getattr(asset, "ip_or_hostname", "N/A"),
                "criticality": getattr(asset, "criticality_score", 0),
                "internet_facing": getattr(asset, "is_internet_facing", False),
                "weight_w_i": getattr(item, "weight_w_i", None),
                "criticality_modifier": getattr(item, "criticality_modifier", None),
                "survival_product": getattr(item, "survival_product", None),
                "combined_threat_prob": getattr(item, "combined_threat_prob", None),
                "risk_score": score,
                "risk_tier": tier,
                "open_indicators": getattr(item, "open_indicator_count", 0),
            }
        )
    df = pd.DataFrame(rows)
    if not df.empty:
        for col in (
            "criticality",
            "weight_w_i",
            "criticality_modifier",
            "survival_product",
            "combined_threat_prob",
            "risk_score",
            "open_indicators",
        ):
            if col in df.columns:
                df[col] = pd.to_numeric(df[col], errors="coerce")
    return df


def _remediation_to_df(summary) -> pd.DataFrame:
    plan = getattr(summary, "remediation_plan", None) or []
    rows = []
    for item in plan:
        d = _to_dict_safe(item)
        rows.append(
            {
                "rank": d.get("rank"),
                "asset_id": d.get("asset_id", ""),
                "asset_name": d.get("asset_name", ""),
                "category": d.get("category", ""),
                "identifier_key": d.get("identifier_key", ""),
                "rpi_score": d.get("rpi_score"),
            }
        )
    return pd.DataFrame(rows)


def _render_risk_charts(df: pd.DataFrame, key_prefix: str = "chart") -> None:
    if df.empty:
        st.info("No per-asset risk rows available to chart yet.")
        return

    c1, c2 = st.columns(2)
    with c1:
        st.subheader("Risk Score (R_i) by Asset")
        if "risk_score" in df.columns and df["risk_score"].notna().any():
            df_sorted = df.sort_values("risk_score", ascending=False)
            if px is not None:
                fig = px.bar(
                    df_sorted,
                    x="risk_score",
                    y="asset_name",
                    color="risk_tier",
                    orientation="h",
                    labels={"risk_score": "Risk Score (R_i)", "asset_name": "Asset"},
                )
                fig.update_layout(yaxis={"categoryorder": "total ascending"}, height=360)
                st.plotly_chart(fig, use_container_width=True, key=f"{key_prefix}_bar")
            else:
                st.bar_chart(df_sorted.set_index("asset_name")["risk_score"])
        else:
            st.info("No numeric risk_score_r_i values found.")

    with c2:
        st.subheader("Assets by Type")
        type_counts = df["asset_type"].value_counts().reset_index()
        type_counts.columns = ["asset_type", "count"]
        if px is not None:
            fig2 = px.pie(type_counts, names="asset_type", values="count", hole=0.4)
            fig2.update_layout(height=360)
            st.plotly_chart(fig2, use_container_width=True, key=f"{key_prefix}_pie")
        else:
            st.bar_chart(type_counts.set_index("asset_type")["count"])


def render_page_1_home_overview(*args, **kwargs) -> None:
    st.header("1. Home / Overview")
    _, summary, _ = _extract_context(args, kwargs)
    df = _asset_results_to_df(summary)

    if df.empty:
        st.info("No risk evaluation data available for this dataset.")
        return

    tiers = ["Critical", "High", "Medium", "Low"]
    counts = {t: int((df["risk_tier"] == t).sum()) for t in tiers}

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Critical Risk", counts["Critical"])
    c2.metric("High Risk", counts["High"])
    c3.metric("Medium Risk", counts["Medium"])
    c4.metric("Low Risk", counts["Low"])

    tier_df = pd.DataFrame([{"Risk Tier": t, "Assets": counts[t]} for t in tiers])
    if px is not None:
        fig = px.bar(tier_df, x="Risk Tier", y="Assets", color="Risk Tier")
        fig.update_layout(height=340)
        st.plotly_chart(fig, use_container_width=True, key="p1_tiers_bar")
    else:
        st.bar_chart(tier_df.set_index("Risk Tier")["Assets"])


def render_page_2_asset_management(*args, **kwargs) -> None:
    st.header("2. SME Asset Management")
    db, summary, data_source = _extract_context(args, kwargs)
    df = _asset_results_to_df(summary)

    if df.empty and db is not None:
        raw_df = _records_to_df(db.get_assets(data_source=data_source))
        if not raw_df.empty:
            df = pd.DataFrame(
                {
                    "asset_id": raw_df.get("asset_id", ""),
                    "asset_name": raw_df.get("asset_name", ""),
                    "asset_type": raw_df.get("asset_type", ""),
                    "department": raw_df.get("owner_department", ""),
                    "ip_host": raw_df.get("ip_or_hostname", ""),
                }
            )

    if df.empty:
        st.info("No assets found for the selected dataset.")
        return

    table_df = df[["asset_id", "asset_name", "asset_type", "department", "ip_host"]].rename(
        columns={
            "asset_id": "Asset ID",
            "asset_name": "Asset Name",
            "asset_type": "Type",
            "department": "Department",
            "ip_host": "IP / Host",
        }
    )
    st.dataframe(table_df, use_container_width=True, hide_index=True)


def render_page_3_cybersecurity_indicators(*args, **kwargs) -> None:
    st.header("3. Cybersecurity Indicators")
    db, summary, data_source = _extract_context(args, kwargs)
    ind_df = pd.DataFrame()
    if db is not None:
        ind_df = _records_to_df(db.get_indicators(data_source=data_source, status=None))
    if ind_df.empty:
        ind_df = _remediation_to_df(summary)
    if ind_df.empty:
        st.info("No indicators found for the selected dataset.")
        return
    if "category" in ind_df.columns:
        st.bar_chart(ind_df["category"].value_counts())
    st.dataframe(ind_df, use_container_width=True, hide_index=True)


def render_page_4_risk_assessment(*args, **kwargs) -> None:
    st.header("4. Risk Assessment")
    _, summary, _ = _extract_context(args, kwargs)
    df = _asset_results_to_df(summary)

    st.subheader("Mathematical Risk Assessment Model")
    st.latex(r"S(I_{ik}, t) = \min\left(1.0,\; S_0(k) \cdot D(t, t_0) \cdot \Phi_{ik}\right)")
    st.latex(r"R_i(t) = 100 \times \left[1 - \prod_{k \in K_i} \left(1 - C_{ik} \cdot S(I_{ik}, t)\right)\right] \times \left(\frac{A_i}{5}\right)^{0.5}")
    st.latex(r"R_{\text{sys}} = 0.65 \cdot \max_i(R_i) + 0.35 \cdot \sum_i (w_i \cdot R_i)")

    with st.expander("Worked Example"):
        st.markdown(
            "- Asset criticality `A_i = 5` (modifier `1.0`), internet-facing `Psi = 1.4`, open indicator `S0 = 0.8`, `C = 0.9`, `D = 1.0`, `Gamma = 1.0`.\n"
            "- Effective severity: `S = min(1.0, 0.8 * 1.0 * 1.4) = 1.0`\n"
            "- Weighted impact: `C * S = 0.9` -> survival term `0.1` -> `R_i = 100 * (1 - 0.1) * 1.0 = 90.0`."
        )

    if df.empty:
        st.info("No evaluated assets available for live breakdown.")
        return

    st.subheader("Live Step-by-Step Mathematical Breakdown")
    labels = df["asset_id"].astype(str) + " — " + df["asset_name"].astype(str)
    idx = st.selectbox("Select an asset", options=list(range(len(df))), format_func=lambda i: labels.iloc[i])
    row = df.iloc[idx]

    breakdown_df = pd.DataFrame(
        [
            {"Step": "Open Indicators", "Value": int(row.get("open_indicators", 0))},
            {"Step": "Criticality Modifier (A_i/5)^0.5", "Value": round(float(row["criticality_modifier"]), 4) if pd.notna(row["criticality_modifier"]) else "N/A"},
            {"Step": "Weight (w_i)", "Value": round(float(row["weight_w_i"]), 4) if pd.notna(row["weight_w_i"]) else "N/A"},
            {"Step": "Survival Product", "Value": round(float(row["survival_product"]), 4) if pd.notna(row["survival_product"]) else "N/A"},
            {"Step": "Combined Threat Prob", "Value": round(float(row["combined_threat_prob"]), 4) if pd.notna(row["combined_threat_prob"]) else "N/A"},
            {"Step": "Asset Risk Score (R_i)", "Value": round(float(row["risk_score"]), 2) if pd.notna(row["risk_score"]) else "N/A"},
            {"Step": "Risk Tier", "Value": row.get("risk_tier", "Low")},
        ]
    )
    st.dataframe(breakdown_df, use_container_width=True, hide_index=True)


def render_page_5_risk_visualisation(*args, **kwargs) -> None:
    st.header("5. Risk Visualisation")
    db, summary, data_source = _extract_context(args, kwargs)
    df = _asset_results_to_df(summary)
    _render_risk_charts(df, key_prefix="p5")

    if not df.empty and px is not None:
        st.subheader("Criticality vs. Open Indicators")
        fig = px.scatter(df, x="criticality", y="open_indicators", color="asset_type", hover_name="asset_name")
        st.plotly_chart(fig, use_container_width=True, key="p5_scatter")

    if db is not None:
        hist_df = _records_to_df(db.get_risk_history(data_source=data_source))
        if not hist_df.empty:
            st.subheader("Risk History Snapshot")
            st.dataframe(hist_df, use_container_width=True, hide_index=True)


def render_page_6_remediation_recommendations(*args, **kwargs) -> None:
    st.header("6. Remediation Recommendations")
    st.caption("Automated Cybersecurity Remediation and Recommendation Engine")

    _, summary, _ = _extract_context(args, kwargs)
    rem_df = _remediation_to_df(summary)

    catalog = pd.DataFrame(
        [
            {"Urgency": "Critical", "Action": "Isolate affected host & revoke active sessions", "Control": "CIS v8 12 / ISO 27001 A.5.24"},
            {"Urgency": "Critical", "Action": "Emergency out-of-band patching for CISA KEV vulnerabilities", "Control": "CIS v8 7.4 / CISA KEV"},
            {"Urgency": "High", "Action": "Enforce MFA, disable legacy auth & rotate privileged keys", "Control": "CIS v8 6.3 / ISO 27001 A.5.17"},
            {"Urgency": "High", "Action": "Restore EDR tamper protection & perimeter firewall rules", "Control": "CIS v8 10.1 / ISO 27001 A.8.16"},
            {"Urgency": "Medium", "Action": "Segment network zones & restrict exposed management ports", "Control": "CIS v8 12.2 / ISO 27001 A.8.22"},
            {"Urgency": "Medium", "Action": "Patch non-KEV CVEs in upcoming maintenance cycle", "Control": "CIS v8 7.3 / ISO 27001 A.8.8"},
            {"Urgency": "Low", "Action": "Tune telemetry retention, baselines & runbooks", "Control": "CIS v8 8.2 / ISO 27001 A.8.15"},
        ]
    )

    c1, c2 = st.columns(2)
    c3, c4 = st.columns(2)
    with c1:
        st.subheader("Critical Urgency Actions")
        st.dataframe(catalog[catalog["Urgency"] == "Critical"], use_container_width=True, hide_index=True)
    with c2:
        st.subheader("High Urgency Actions")
        st.dataframe(catalog[catalog["Urgency"] == "High"], use_container_width=True, hide_index=True)
    with c3:
        st.subheader("Medium Urgency Actions")
        st.dataframe(catalog[catalog["Urgency"] == "Medium"], use_container_width=True, hide_index=True)
    with c4:
        st.subheader("Low Urgency Actions")
        st.dataframe(catalog[catalog["Urgency"] == "Low"], use_container_width=True, hide_index=True)

    st.subheader("Full Recommendation Catalog")
    st.dataframe(catalog, use_container_width=True, hide_index=True)

    if not rem_df.empty:
        st.subheader("Prioritized RPI Queue")
        st.dataframe(rem_df, use_container_width=True, hide_index=True)


def render_page_7_data_import(*args, **kwargs) -> None:
    st.header("7. Data Import")
    db, _, data_source = _extract_context(args, kwargs)
    uploaded = st.file_uploader("Upload CSV or JSON indicators", type=["csv", "json"])
    if uploaded is not None:
        st.success(f"Selected {uploaded.name} ({uploaded.size} bytes)")
    if db is not None:
        logs_df = _records_to_df(db.get_deduplication_logs(data_source=data_source))
        if not logs_df.empty:
            st.subheader("SHA-256 Deduplication Logs")
            st.dataframe(logs_df, use_container_width=True, hide_index=True)


def render_page_8_system_settings(*args, **kwargs) -> None:
    st.header("8. System Settings")
    st.caption("Evaluation environment, scoring thresholds, persistence status, and snapshot history.")

    db, summary, data_source = _extract_context(args, kwargs)

    tier = getattr(summary, "system_risk_tier", None)
    tier_val = getattr(tier, "value", str(tier)) if tier is not None else "N/A"
    r_sys = getattr(summary, "system_risk_r_sys", None)
    w_mean = getattr(summary, "weighted_mean_asset_risk", None)
    max_risk = getattr(summary, "max_asset_risk", None)
    total_assets = getattr(summary, "total_assets", 0)
    open_inds = getattr(summary, "total_open_indicators", 0)
    eval_at = getattr(summary, "evaluated_at", "N/A")

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("System Risk (R_sys)", f"{float(r_sys):.2f}" if isinstance(r_sys, (int, float)) else "N/A", delta=tier_val)
    k2.metric("Max Asset Risk", f"{float(max_risk):.2f}" if isinstance(max_risk, (int, float)) else "N/A")
    k3.metric("Weighted Mean Risk", f"{float(w_mean):.2f}" if isinstance(w_mean, (int, float)) else "N/A")
    k4.metric("Monitored Scope", f"{total_assets} Assets / {open_inds} Open")

    st.subheader("Environment & Scoring Parameters")
    left, right = st.columns(2)

    with left:
        env_df = pd.DataFrame(
            [
                {"Setting": "Active Dataset Mode", "Value": str(data_source or "SIMULATED")},
                {"Setting": "Application Version", "Value": str(APP_VERSION)},
                {"Setting": "Last Evaluated (UTC)", "Value": str(eval_at)},
                {"Setting": "SQLite Database", "Value": str(getattr(db, "db_path", "N/A"))},
                {"Setting": "Risk Classification Tiers", "Value": "Low (<25), Medium (25–49.9), High (50–74.9), Critical (75–100)"},
            ]
        )
        st.dataframe(env_df, use_container_width=True, hide_index=True)

    with right:
        model_df = pd.DataFrame(
            [
                {"Parameter": "System Weighting (alpha)", "Value": f"{ALPHA_SYSTEM_RISK:.2f} max / {1.0 - ALPHA_SYSTEM_RISK:.2f} weighted"},
                {"Parameter": "Criticality Exponent (beta)", "Value": f"{BETA_CRITICALITY_EXPONENT:.2f}"},
                {"Parameter": "CTI Decay Rate (lambda)", "Value": f"{LAMBDA_TEMPORARY_CTI:.2f}/day (Persistent: {LAMBDA_PERSISTENT:.2f})"},
                {"Parameter": "Exploitability Multipliers", "Value": f"KEV {OMEGA_CISA_KEV}x | EPSS>={EPSS_THRESHOLD} {OMEGA_EPSS_HIGH}x"},
                {"Parameter": "Exposure & Control Bounds", "Value": f"WAN {PSI_INTERNET_FACING}x | Gamma [{GAMMA_CTRL_MIN}, {GAMMA_CTRL_MAX}]"},
            ]
        )
        st.dataframe(model_df, use_container_width=True, hide_index=True)

    st.subheader("Snapshot Controls")
    act1, act2, act3 = st.columns([1, 1, 2])
    with act1:
        if st.button("Save Snapshot Now", use_container_width=True):
            if db is not None and summary is not None:
                db.save_risk_snapshot(summary)
                st.success("Saved current risk snapshot to SQLite.")
                st.rerun()
    with act2:
        if data_source == "REAL" and st.button("Clear REAL Dataset", use_container_width=True):
            if db is not None:
                db.clear_data_by_source("REAL")
                st.session_state.pop("summary", None)
                st.warning("Cleared REAL dataset records.")
                st.rerun()

    if db is not None:
        hist_df = _records_to_df(db.get_risk_history(data_source=data_source))
        if not hist_df.empty:
            st.subheader("Saved Risk Snapshots")
            display_cols = [
                c
                for c in [
                    "snapshot_id",
                    "evaluated_at",
                    "system_risk_score",
                    "risk_level",
                    "max_asset_risk",
                    "weighted_mean_risk",
                    "total_assets",
                    "active_indicator_count",
                    "data_source",
                ]
                if c in hist_df.columns
            ]
            clean_hist = hist_df[display_cols].copy()
            for col in ("system_risk_score", "max_asset_risk", "weighted_mean_risk"):
                if col in clean_hist.columns:
                    clean_hist[col] = pd.to_numeric(clean_hist[col], errors="coerce").round(2)
            st.dataframe(clean_hist, use_container_width=True, hide_index=True)

    with st.expander("Developer Diagnostics (Raw Metadata)"):
        st.json(
            {
                "active_data_source": data_source,
                "db_path": str(getattr(db, "db_path", "")),
                "evaluated_at": eval_at,
                "system_risk_r_sys": round(float(r_sys), 4) if isinstance(r_sys, (int, float)) else None,
                "system_risk_tier": tier_val,
                "total_assets": total_assets,
                "total_open_indicators": open_inds,
            }
        )
