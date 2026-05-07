#!/usr/bin/env python3
import json
import re
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW_PATH = ROOT / "data" / "blogmojo_plugins_raw.json"
OUT_PATH = ROOT / "src" / "rules" / "wordpress" / "plugin_risk_map.json"

STATUS_MAP = {
    "DSGVO-konform": "compliant",
    "Mit Lösung nutzbar": "usable_with_solution",
    "Problematisch": "problematic",
    "Unklar": "unclear",
}

COOKIE_MAP = {
    "Nein": "none",
    "FP": "first_party",
    "TP": "third_party",
}

CATEGORY_MAP = {
    "Sonstige": "other",
    "Wartung & Administration": "maintenance_admin",
    "SEO": "seo",
    "Social Plugins": "social_plugins",
    "Design & Page Builder": "design_page_builder",
    "Bilder & Medien": "images_media",
    "Sicherheit": "security",
    "Code (CSS, JS etc.)": "code_customization",
    "Ladezeit & Performance": "performance",
    "WooCommerce": "woocommerce",
    "Statistik & Analytics": "analytics",
    "Kontaktformulare": "contact_forms",
    "Editor": "editor",
    "Backup & Migration": "backup_migration",
    "Anti-Spam": "anti_spam",
    "Newsletter & Lead-Generierung": "newsletter_lead_generation",
    "Membership & Community": "membership_community",
    "Kommentar-Plugins": "comment_plugins",
}

MANUAL_TAG_OVERRIDES = {
    "jetpack": ["tracking", "analytics", "wordpress_com"],
    "google-analytics-for-wordpress": ["tracking", "analytics"],
    "mailpoet": ["newsletter", "third_party"],
}


def slug_from_url(url: str | None) -> str | None:
    if not url:
        return None
    m = re.search(r"/plugins/([^/?#]+)/?", url)
    return m.group(1).strip() if m else None


def slugify_name(name: str | None) -> str | None:
    if not name:
        return None
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug or None


def normalize_version(version: str | None) -> str | None:
    if not version:
        return None
    cleaned = version.strip()
    if cleaned.startswith("v") and len(cleaned) > 1 and cleaned[1].isdigit():
        cleaned = cleaned[1:]
    return cleaned or None


def category_tags(category_key: str) -> list[str]:
    tags = {
        "analytics": ["analytics", "tracking"],
        "social_plugins": ["social_embed", "third_party"],
        "newsletter_lead_generation": ["newsletter", "marketing"],
        "contact_forms": ["user_input", "personal_data"],
        "membership_community": ["accounts", "personal_data"],
        "woocommerce": ["commerce", "customer_data"],
        "images_media": ["media_embed"],
        "comment_plugins": ["user_generated_content", "personal_data"],
    }
    return tags.get(category_key, [])


def score_plugin(gdpr_status: str, cookies: str, category_key: str, text_blob: str, lifecycle: list[str]) -> tuple[int, str, list[str]]:
    score = 0
    risk_tags = set(category_tags(category_key))

    status_points = {
        "compliant": 5,
        "usable_with_solution": 35,
        "unclear": 45,
        "problematic": 70,
    }
    score += status_points.get(gdpr_status, 30)

    cookie_points = {
        "none": 0,
        "first_party": 10,
        "third_party": 30,
        "unknown": 15,
    }
    score += cookie_points.get(cookies, 15)

    lower = text_blob.lower()
    if any(k in lower for k in ["tracking", "analytics", "pixel", "tag manager"]):
        score += 20
        risk_tags.update(["tracking", "analytics"])
    if any(k in lower for k in ["google", "facebook", "meta", "x.com", "tiktok", "youtube", "vimeo", "maps"]):
        score += 12
        risk_tags.add("third_party")
    if any(k in lower for k in ["cookie", "consent", "einwilligung"]):
        risk_tags.add("cookies")
    if any(k in lower for k in ["newsletter", "mail", "lead"]):
        risk_tags.add("marketing")

    if lifecycle:
        score += 10
        risk_tags.add("deprecated_or_removed")

    score = max(0, min(100, score))
    if score >= 60:
        severity = "high"
    elif score >= 25:
        severity = "warn"
    else:
        severity = "info"

    return score, severity, sorted(risk_tags)


def main() -> None:
    raw = json.loads(RAW_PATH.read_text(encoding="utf-8"))
    out_plugins = []

    for entry in raw.get("plugins", []):
        slug = slug_from_url(entry.get("plugin_url"))
        if not slug:
            slug = slugify_name(entry.get("name"))
        if not slug:
            continue

        gdpr_status = STATUS_MAP.get(entry.get("gdpr_status"), "unclear")
        category_de = entry.get("category")
        category_key = CATEGORY_MAP.get(category_de, "other")
        cookies = COOKIE_MAP.get(entry.get("cookies"), "unknown")
        lifecycle = entry.get("lifecycle_badges") or []
        blob = " ".join(
            [
                entry.get("name") or "",
                entry.get("description") or "",
                entry.get("raw_text") or "",
            ]
        )
        risk_score, severity, risk_tags = score_plugin(
            gdpr_status, cookies, category_key, blob, lifecycle
        )
        if slug in MANUAL_TAG_OVERRIDES:
            risk_tags = sorted(set(risk_tags).union(MANUAL_TAG_OVERRIDES[slug]))

        out_plugins.append(
            {
                "slug": slug,
                "name": entry.get("name"),
                "description": entry.get("description"),
                "gdpr_status": gdpr_status,
                "category": category_key,
                "version_tested": normalize_version(entry.get("version")),
                "cookies": cookies,
                "risk_score": risk_score,
                "severity": severity,
                "risk_tags": risk_tags,
            }
        )

    out_plugins.sort(key=lambda p: p["slug"])
    output = {
        "schema": "gdpr.rules.wordpress_risk.v3",
        "source": "blogmojo-snapshot",
        "source_url": raw.get("source_url"),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "note": "Generated from Blogmojo raw snapshot. Review entries manually before release.",
        "plugins": out_plugins,
    }
    OUT_PATH.write_text(
        json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Generated {len(out_plugins)} plugins in {OUT_PATH}")


if __name__ == "__main__":
    main()
