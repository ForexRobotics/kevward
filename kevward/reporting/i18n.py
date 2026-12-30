# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Report languages (#180).

The HTML report's frame — headings, explanations, labels, summary lines — can
be rendered in another language with ``[report] lang`` or
``kevward report --lang``. Finding titles and details written by plugins stay
in English for now (phase 2), as do JSON and CLI output.

No gettext/.mo build step and no dependency: messages are keyed by their
English text (a ``str.format`` template), so the renderer stays readable and
anything missing from a catalog falls back to English. Values passed in are
already HTML-escaped by the caller; catalog text is trusted markup.
"""

from __future__ import annotations

from collections.abc import Callable

DEFAULT_LANG = "en"
SUPPORTED = ("en", "ja", "de")

Translator = Callable[..., str]

JA: dict[str, str] = {
    # --- page / header ---
    "kevward report — {host}": "kevward レポート — {host}",
    "{os} · generated {generated}": "{os} · 生成 {generated}",
    "reboot required: <b>{reboot}</b> · {sched}": "再起動: <b>{reboot}</b> · {sched}",
    "kevward {version} · {config}": "kevward {version} · {config}",
    "YES": "必要",
    "no": "不要",
    "after pending updates": "保留中の更新を入れた後に必要",
    "reboot scheduled: <b>{when}</b>": "再起動の予約: <b>{when}</b>",
    "apt lists: <b>refresh FAILED</b>": "apt リスト: <b>更新に失敗</b>",
    "apt lists: <b>{when} UTC ({hours} h ago)</b>":
        "apt リスト: <b>{when} UTC（{hours} 時間前）</b>",
    "apt lists: {when} UTC ({hours} h ago)": "apt リスト: {when} UTC（{hours} 時間前）",
    "(previous report: {before}, {change})": "（前回のレポート: {before}、{change}）",
    "fail2ban sshd jail — total failed <b>{failed}</b> · total banned "
    "<b>{banned}</b> (since fail2ban started)":
        "fail2ban の sshd jail — 累計の失敗 <b>{failed}</b> · 累計 BAN <b>{banned}</b>"
        "（fail2ban の起動以降）",
    "fail2ban sshd jail — total failed <b>{failed}</b> · total banned "
    "<b>{banned}</b> (fail2ban's counters since it started {when})":
        "fail2ban の sshd jail — 累計の失敗 <b>{failed}</b> · 累計 BAN <b>{banned}</b>"
        "（fail2ban の数え方。{when} の起動から。直近 24 時間の数はログから数えています）",
    " · last 24 h: <b>{n}</b> attempts from <b>{s}</b> sources (≈{per} per source)":
        " · 直近 24 時間: <b>{s}</b> 件の送信元から <b>{n}</b> 回（1 送信元あたり約 {per} 回）",
    "new check ({version})": "新しいチェック（{version}）",
    "new": "新規",
    "escalated: {was} → {now}": "格上げ：{was} → {now}",
    "since the previous report ({version}): {new_check} new check(s) · "
    "{new} new · {escalated} escalated · {resolved} resolved":
        "前回のレポート（{version}）から: 新しいチェック {new_check} 件 · 新規 {new} 件 · "
        "格上げ {escalated} 件 · 解消 {resolved} 件",
    "none": "なし",
    "unknown": "不明",
    "config: {source}": "設定: {source}",
    "config: {source} (UNREADABLE — using defaults)":
        "設定: {source}（読み込めません — 既定値で動作中）",
    "config: defaults": "設定: 既定値",
    "({n} ignored setting{s} — see findings)": "（無視された設定 {n} 件 — 指摘を参照）",
    "rules loaded: allowed_outbound {o} · allowed_forced_commands {f}":
        "読み込んだルール: allowed_outbound {o} 件 · allowed_forced_commands {f} 件",
    "counts include {n} audit indicator{s} (see Host compromise indicators)":
        "件数には audit の兆候 {n} 件を含みます（「侵入の痕跡」を参照）",
    "defensive posture report": "防御態勢レポート",
    "source": "ソース",
    # --- categories / summary (layout aligned with stille-hunter's report) ---
    "This host": "このホストの状態",
    "Attacks on this host": "このホストへの攻撃",
    "Signs of intrusion": "侵入の痕跡",
    "Summary": "サマリー",
    "{n} critical/high finding{s} to act on": "対応が必要な指摘（緊急・高）が {n} 件あります",
    "actively-exploited CVEs (CISA KEV) that apply to this host: {n}":
        "悪用中の脆弱性（CISA KEV）がこのホストに {n} 件該当します",
    "; ": "。",
    ".": "。",
    "No critical or high findings, and no actively-exploited CVE applies to this host.":
        "緊急・高の指摘はなく、このホストに該当する悪用中の脆弱性（CISA KEV）もありません。",
    "to act on (critical/high): <b>{n}</b>": "要対応（緊急・高）: <b>{n}</b>",
    # --- severities / kinds ---
    "critical": "緊急",
    "high": "高",
    "medium": "中",
    "low": "低",
    "info": "情報",
    "security_update": "セキュリティ更新",
    "minor_upgrade": "マイナー更新",
    "config": "設定",
    "vulnerability": "脆弱性",
    # --- findings ---
    "Findings": "指摘",
    "Sev": "重要度",
    "Service": "サービス",
    "Kind": "種類",
    "Title": "内容",
    "{n} apt row{s} not repeated: the same package update is listed under its "
    "service (counted once)":
        "apt の {n} 行は省略しました: 同じパッケージの更新を各サービスの行に表示しています"
        "（1 件として集計）",
    "No package or config findings (audit indicators are listed below).":
        "パッケージや設定の指摘はありません（audit の兆候は下に表示）。",
    "No findings.": "指摘はありません。",
    "still old: {items}": "未更新: {items}",
    "+{n} more": "ほか {n} 件",
    "{n} other {src} package{s} already at {version}":
        "同じソース（{src}）の他の {n} パッケージは {version} に更新済み",
    "{n} other {src} package{s} already upgraded":
        "同じソース（{src}）の他の {n} パッケージは更新済み",
    "{n} other package{s} already at {version}":
        "他の {n} パッケージは {version} に更新済み",
    "{n} other package{s} already upgraded": "他の {n} パッケージは更新済み",
    "advisories": "アドバイザリ",
    # --- CISA KEV ---
    "Actively-exploited (CISA KEV) relevant to this host":
        "このホストに関係する悪用中の脆弱性（CISA KEV）",
    "Catalog: {size} CVEs · matches: <b>{matches}</b> · ransomware-linked: "
    "<b>{ransomware}</b>":
        "カタログ: {size} 件 · 一致: <b>{matches}</b> · ランサムウェア関連: "
        "<b>{ransomware}</b>",
    " · <b>{n}</b> applicable here": " · 該当 <b>{n}</b>",
    " · {n} possible": " · 可能性あり {n}",
    " · {n} already fixed": " · 修正済み {n}",
    " · {n} n/a by host config": " · 対象外（設定） {n}",
    " · {n} n/a for this release": " · 対象外（リリース） {n}",
    " · <b style='color:#b8860b'>{n}</b> not checked":
        " · 未確認 <b style='color:#b8860b'>{n}</b>",
    " · {n} not checked": " · 未確認 {n}",
    "<br><b style='color:#b8860b'>CVE cache not writable ({dir})</b> — run as root "
    "or set XDG_CACHE_HOME; 'not checked' CVEs will not resolve":
        "<br><b style='color:#b8860b'>CVE キャッシュに書き込めません（{dir}）</b> — "
        "root で実行するか XDG_CACHE_HOME を設定してください。未確認の CVE が解消しません",
    "· (cached snapshot)": "·（キャッシュのスナップショット）",
    "Name-matched against software on this host, then cross-checked against "
    "installed versions via Ubuntu security data: <b>applicable</b> = affected and "
    "not yet patched on this host, <b>fixed</b> = already at/after the fixed "
    "version, <b>possible</b> = looked up, but no installed package for this "
    "release to judge (treat as name-level only), <b>unchecked</b> = the lookup "
    "did not complete this run (network or time budget) — re-run to resolve, "
    "<b>n/a (config)</b> = exploitable only under a configuration this host does "
    "not have (reason shown), <b>n/a (release)</b> = Ubuntu's data shows it cannot "
    "affect this release, e.g. fixed upstream before this kernel series (reason "
    "shown; listed separately below).":
        "このホストのソフトウェアと名前で照合し、Ubuntu のセキュリティデータで"
        "インストール済みの版と突き合わせています。"
        "<b>該当</b> = 影響があり、このホストではまだ修正されていない。"
        "<b>修正済み</b> = 修正版かそれ以降の版になっている。"
        "<b>可能性あり</b> = 調べたが、このリリースで判断できるパッケージが入っていない"
        "（名前の一致だけとして扱う）。"
        "<b>未確認</b> = 今回は調べ終わらなかった（ネットワークか時間の制限）。"
        "もう一度実行すると解消します。"
        "<b>対象外（設定）</b> = このホストにない設定のときだけ悪用できる（理由を表示）。"
        "<b>対象外（リリース）</b> = Ubuntu のデータではこのリリースに影響しない。"
        "たとえば、このカーネル系列より前に上流で修正済み（理由を表示。下に別に表示）。",
    "Matched by product name against software detected on this host. This flags "
    "<em>possible</em> exposure — confirm version-level applicability for each "
    "CVE before acting.":
        "このホストで見つかったソフトウェアと製品名で照合しています。"
        "影響の<em>可能性</em>を示すだけなので、対応の前に CVE ごとに版で確かめてください。",
    "CVE": "CVE",
    "Status": "状態",
    "Vendor/Product": "ベンダー/製品",
    "Name": "名称",
    "Added": "追加日",
    "No matches.": "一致なし。",
    "{n} n/a for this release (Ubuntu data)":
        "対象外（リリース）: {n} 件（Ubuntu のデータ）",
    "applicable": "該当",
    "fixed": "修正済み",
    "possible": "可能性あり",
    "unchecked": "未確認",
    "n/a (config)": "対象外（設定）",
    "n/a (release)": "対象外（リリース）",
    "n/a on this host": "このホストは対象外",
    "why": "理由",
    # --- attack sources ---
    "Attack sources": "攻撃元",
    "firewall drops <span style='font-size:12px'>({window})</span>: evidence "
    "blocklist <b>{evidence}</b> packets{evidence_size} · operator CIDR blocks "
    "<b>{cidr}</b> packets{cidr_size} · total <b>{total}</b> packets":
        "ファイアウォールで破棄 <span style='font-size:12px'>（{window}）</span>: "
        "証拠ブロックリスト <b>{evidence}</b> パケット{evidence_size} · "
        "運用者の CIDR ブロック <b>{cidr}</b> パケット{cidr_size} · 合計 <b>{total}</b> パケット",
    # set sizes: packets and entries both carry a unit in Japanese (#284)
    "({n} entry)": "（登録 {n} 件）",
    "({n} entries)": "（登録 {n} 件）",
    "since last ruleset load": "ルールセットの読み込み以降",
    "since {start} UTC": "{start} UTC 以降",
    "{label}, {span}": "{label}、{span}",
    "{n} h": "{n} 時間",
    "{n} days": "{n} 日",
    "<b>⚠ kevward firewall not loaded</b> — the blocklist is in use on this host but "
    "table <code>inet kevward</code> is absent, so no IPs are being blocked. Run "
    "<code>sudo kevward firewall apply --yes</code> (after a reinstall: "
    "<code>sudo kevward setup --restore</code>).":
        "<b>⚠ kevward のファイアウォールが読み込まれていません</b> — このホストでは遮断リストを"
        "使っていますが、テーブル <code>inet kevward</code> がないため、どの IP も"
        "遮断されていません。<code>sudo kevward firewall apply --yes</code> を実行してください"
        "（再インストールのあとなら <code>sudo kevward setup --restore</code>）。",
    "firewall drops: <b>not loaded</b>": "ファイアウォールで破棄: <b>読み込まれていません</b>",
    "fail2ban bans — currently banned: <span class=\"kpi\">{live}</span> · unique "
    "offenders seen: <b>{unique}</b>":
        "fail2ban の BAN — 現在 BAN 中: <span class=\"kpi\">{live}</span> · "
        "これまでの攻撃元: <b>{unique}</b>",
    "No fail2ban history found.": "fail2ban の履歴はありません。",
    "sshd auth failures — sources: <b>{sources}</b> · attempts: <b>{attempts}</b>":
        "sshd の認証失敗 — 送信元: <b>{sources}</b> · 試行: <b>{attempts}</b>",
    "No sshd auth failures found.": "sshd の認証失敗はありません。",
    "(all rotated auth logs, {span})": "（ローテート済みを含む全 auth ログ、{span}）",
    "last 24h: <b>{n24}</b> attempts from <b>{s24}</b> sources{vs} · last 7d: <b>{n7}</b>":
        "直近 24 時間: <b>{s24}</b> 件の送信元から <b>{n24}</b> 回{vs} · "
        "直近 7 日: <b>{n7}</b> 回",
    # --- audit ---
    "Host compromise indicators (audit)": "侵入の痕跡（audit）",
    "Read-only scan for a post-intrusion\n    foothold — reverse SSH / tunnels, "
    "reverse-shell or bind-backdoor sockets, and\n    persistence (ld.so.preload, "
    "cron, systemd units, rc, authorized_keys). These\n    flag <em>possible</em> "
    "indicators to review, not confirmed compromise; run as\n    root for full "
    "visibility.":
        "侵入後の足がかりを読み取りだけで調べています。逆向き SSH やトンネル、"
        "リバースシェルや待ち受け型バックドアのソケット、永続化"
        "（ld.so.preload、cron、systemd ユニット、rc、authorized_keys）が対象です。"
        "確認すべき<em>可能性のある</em>兆候を示すもので、侵入が確定したわけでは"
        "ありません。すべてを見るには root で実行してください。",
    "Indicator": "兆候",
    "Detail": "詳細",
    "No compromise indicators found.": "侵入の痕跡は見つかりませんでした。",
    "{line} — matched <code>[audit] allowed_outbound</code>":
        "{line} — <code>[audit] allowed_outbound</code> に一致",
    "{line} — configured in <code>[audit] allowed_outbound</code>":
        "{line} — <code>[audit] allowed_outbound</code> で設定済み",
    "{line} — matched <code>[audit] allowed_forced_commands</code>":
        "{line} — <code>[audit] allowed_forced_commands</code> に一致",
    "{line} — configured in <code>[audit] allowed_forced_commands</code>":
        "{line} — <code>[audit] allowed_forced_commands</code> で設定済み（一致なし）",
    # --- PQC Compass (#356) ---
    "Post-quantum cryptography (PQC Compass)": "ポスト量子暗号（PQC Compass）",
    "The last PQC Compass run failed: {error}": "PQC Compass の前回の実行に失敗しました: {error}",
    "PQC Compass {version} writes a format this kevward does not read "
    "(schema {schema}); update kevward.":
        "PQC Compass {version} の出力形式（schema {schema}）にこの kevward は対応していません。"
        "kevward を更新してください。",
    "PQC Compass {version}, {generated}": "PQC Compass {version}、{generated}",
    "L0: broken by a quantum computer and urgent (exposed long-lived keys)":
        "L0: 量子計算機で破られ、急ぎ対応が必要なもの（外から見える長く使う鍵など）",
    "earliest {when}": "最も早いもの {when}",
    "Next steps:": "次にやること:",
    "since the previous run: {resolved} resolved · {new} new · {improved} improved":
        "前回の実行から: 解決 {resolved} 件 · 新規 {new} 件 · 改善 {improved} 件",
    # --- #371 / #372 ---
    "only after updates this host's settings leave out of apply":
        "このホストの設定で適用しない更新を入れたときだけ必要",
    "all rotated logs{span}: top sources": "ローテートされたログすべて{span}: 送信元の上位",
    "last 24 h: <b>{n}</b> ban events from <b>{s}</b> IPs":
        "直近24時間: BAN <b>{n}</b> 回・<b>{s}</b> IP",
    "No bans in the last 24 h.": "直近24時間の BAN はありません。",
    "No sshd auth failures in the last 24 h.": "直近24時間の sshd 認証失敗はありません。",
    "banned now is 0 because short bans have already expired":
        "BAN 中が 0 なのは、短い BAN がすでに解けているため",
    "ban permanent": "BAN 無期限",
    "ban {span}": "BAN {span}",
    "{n} failures in {span}": "{span} で {n} 回失敗",
    "{n} d": "{n} 日",
    "{n} min": "{n} 分",
    "{n} s": "{n} 秒",
    # --- #376 ---
    "(previous report at {at}: {before}, {change})": "（前回のレポート {at}: {before}、{change}）",
    # --- #390 allowed outbound ---
    "{proc} is running, no connection at scan time": "{proc} は動作中、スキャン時点の接続なし",
    "no {proc} process found": "{proc} のプロセスが見つからない",
    "rules: {rules}; no matching connection at scan time":
        "ルール: {rules}、スキャン時点で一致する接続なし",
    "no match: {rules}": "一致なし: {rules}",
    # --- #393 ssh-gate sources ---
    "NEW source: {kinds} via ssh-gate from {src}{host}{key} — {n} operation(s) {span}{jobs}":
        "初めての接続元：{src}{host} から ssh-gate 経由で {kinds}{key} — {n} 件 {span}{jobs}",
    "NEW source: {kinds} via ssh-gate from {src}{host}{key} — {n} operation(s) {span}{jobs}"
    ", and it exempted itself from fail2ban":
        "初めての接続元：{src}{host} から ssh-gate 経由で {kinds}{key} — {n} 件 {span}{jobs}"
        "。さらに自分を fail2ban の除外に登録した",
    "{kinds} via ssh-gate from {src}{host}, a source this host does not know{key} — "
    "{n} operation(s) {span}{jobs}":
        "このホストが知らない接続元 {src}{host} から ssh-gate 経由で {kinds}{key} — "
        "{n} 件 {span}{jobs}",
    "(report {h} h earlier, at {at}: {before}, {change})":
        "（{h} 時間前のレポート {at}: {before}、{change}）",
    "network": "ネットワーク経由",
    "adjacent": "隣接ネットワーク",
    "local": "ローカル",
    "physical": "物理アクセス",
    "Ubuntu priority {p}": "Ubuntu の優先度 {p}",
    "negligible": "ごく低",
    "up {up}; ": "稼働 {up}、",
    "TCP sockets: {socks}": "TCP ソケット: {socks}",
    "{n} re-keyed after upgrade {old} → {new}": "{n} 件は更新 {old} → {new} で識別子が変わっただけ",
    "apt by hand": "手動の apt",
    "{title} (installed: {source}, {when})": "{title}（入った: {source}, {when}）",
    "resolved by updates: {items}": "更新で解消: {items}",
    " (+{n})": "（ほか {n} 件）",
    "published mitigation ({src}, as published)": "公開されている緩和策（{src}、原文）",
    "no USN published yet; security update from {pocket}":
        "USN はまだ出ていない（{pocket} から来たセキュリティ更新）",
    "CVEs from the package changelog: {cves}": "パッケージの変更履歴にある CVE: {cves}",
    " · about <b>{n}</b> per 24 h": " · 24 時間あたり約 <b>{n}</b>",
    "related Ubuntu notice (for Ubuntu's own build): {link}":
        "関連する Ubuntu の USN（Ubuntu 版向け）: {link}",
}

# German (requested with the console's L10N). Machine-assisted; native
# review welcome. Same keys as JA.
DE: dict[str, str] = {
    'kevward report — {host}':
        'kevward-Bericht — {host}',
    '{os} · generated {generated}':
        '{os} · erstellt {generated}',
    'reboot required: <b>{reboot}</b> · {sched}':
        'Neustart erforderlich: <b>{reboot}</b> · {sched}',
    'kevward {version} · {config}':
        'kevward {version} · {config}',
    'YES':
        'JA',
    'no':
        'nein',
    'after pending updates':
        'nach den ausstehenden Updates',
    'reboot scheduled: <b>{when}</b>':
        'Neustart geplant: <b>{when}</b>',
    'apt lists: <b>refresh FAILED</b>':
        'apt-Listen: <b>Aktualisierung FEHLGESCHLAGEN</b>',
    'apt lists: <b>{when} UTC ({hours} h ago)</b>':
        'apt-Listen: <b>{when} UTC (vor {hours} Std.)</b>',
    'apt lists: {when} UTC ({hours} h ago)':
        'apt-Listen: {when} UTC (vor {hours} Std.)',
    '(previous report: {before}, {change})':
        '(vorheriger Bericht: {before}, {change})',
    "fail2ban sshd jail — total failed <b>{failed}</b> · total banned "
    "<b>{banned}</b> (since fail2ban started)":
        "fail2ban-sshd-Jail — Fehlschläge gesamt <b>{failed}</b> · Sperren gesamt "
        "<b>{banned}</b> (seit dem Start von fail2ban)",
    "fail2ban sshd jail — total failed <b>{failed}</b> · total banned "
    "<b>{banned}</b> (fail2ban's counters since it started {when})":
        "fail2ban-sshd-Jail — Fehlschläge gesamt <b>{failed}</b> · Sperren gesamt "
        "<b>{banned}</b> (Zähler von fail2ban seit dem Start {when}; die letzten 24 Std. "
        "aus dem Log)",
    " · last 24 h: <b>{n}</b> attempts from <b>{s}</b> sources (≈{per} per source)":
        " · letzte 24 Std.: <b>{n}</b> Versuche von <b>{s}</b> Quellen (≈{per} pro Quelle)",
    'new check ({version})':
        'neue Prüfung ({version})',
    'new':
        'neu',
    'escalated: {was} → {now}':
        'hochgestuft: {was} → {now}',
    'since the previous report ({version}): {new_check} new check(s) · {new} new · {escalated} '
    'escalated · {resolved} resolved':
        'seit dem vorherigen Bericht ({version}): {new_check} neue Prüfung(en) · {new} neu · '
        '{escalated} hochgestuft · {resolved} behoben',
    'none':
        'keine',
    'unknown':
        'unbekannt',
    'config: {source}':
        'Konfiguration: {source}',
    'config: {source} (UNREADABLE — using defaults)':
        'Konfiguration: {source} (NICHT LESBAR — Standardwerte aktiv)',
    'config: defaults':
        'Konfiguration: Standardwerte',
    '({n} ignored setting{s} — see findings)':
        '({n} ignorierte Einstellung(en) — siehe Befunde)',
    'rules loaded: allowed_outbound {o} · allowed_forced_commands {f}':
        'geladene Regeln: allowed_outbound {o} · allowed_forced_commands {f}',
    'counts include {n} audit indicator{s} (see Host compromise indicators)':
        'die Zahlen enthalten {n} audit-Indikator(en) (siehe Anzeichen einer Kompromittierung)',
    'defensive posture report':
        'Bericht zur Sicherheitslage',
    'source':
        'Quelle',
    'This host':
        'Dieser Host',
    'Attacks on this host':
        'Angriffe auf diesen Host',
    'Signs of intrusion':
        'Anzeichen eines Eindringens',
    'Summary':
        'Zusammenfassung',
    '{n} critical/high finding{s} to act on':
        '{n} kritische/hohe Befund(e) erfordern Handeln',
    'actively-exploited CVEs (CISA KEV) that apply to this host: {n}':
        'aktiv ausgenutzte CVEs (CISA KEV), die diesen Host betreffen: {n}',
    '; ':
        '; ',
    '.':
        '.',
    'No critical or high findings, and no actively-exploited CVE applies to this host.':
        'Keine kritischen oder hohen Befunde, und keine aktiv ausgenutzte CVE betrifft diesen '
        'Host.',
    'to act on (critical/high): <b>{n}</b>':
        'Handlungsbedarf (kritisch/hoch): <b>{n}</b>',
    'critical':
        'kritisch',
    'high':
        'hoch',
    'medium':
        'mittel',
    'low':
        'niedrig',
    'info':
        'Info',
    'security_update':
        'Sicherheitsupdate',
    'minor_upgrade':
        'kleines Update',
    'config':
        'Konfiguration',
    'vulnerability':
        'Schwachstelle',
    'Findings':
        'Befunde',
    'Sev':
        'Stufe',
    'Service':
        'Dienst',
    'Kind':
        'Art',
    'Title':
        'Inhalt',
    '{n} apt row{s} not repeated: the same package update is listed under its service (counted '
    'once)':
        '{n} apt-Zeile(n) nicht wiederholt: dasselbe Paket-Update steht beim zugehörigen '
        'Dienst (einmal gezählt)',
    'No package or config findings (audit indicators are listed below).':
        'Keine Paket- oder Konfigurationsbefunde (audit-Indikatoren stehen unten).',
    'No findings.':
        'Keine Befunde.',
    'still old: {items}':
        'noch alt: {items}',
    '+{n} more':
        '+{n} weitere',
    '{n} other {src} package{s} already at {version}':
        '{n} weitere(s) Paket(e) aus {src} bereits auf {version}',
    '{n} other {src} package{s} already upgraded':
        '{n} weitere(s) Paket(e) aus {src} bereits aktualisiert',
    '{n} other package{s} already at {version}':
        '{n} weitere(s) Paket(e) bereits auf {version}',
    '{n} other package{s} already upgraded':
        '{n} weitere(s) Paket(e) bereits aktualisiert',
    'advisories':
        'Sicherheitshinweise',
    'Actively-exploited (CISA KEV) relevant to this host':
        'Aktiv ausgenutzt (CISA KEV) und für diesen Host relevant',
    'Catalog: {size} CVEs · matches: <b>{matches}</b> · ransomware-linked: <b>{ransomware}</b>':
        'Katalog: {size} CVEs · Treffer: <b>{matches}</b> · mit Ransomware verbunden: '
        '<b>{ransomware}</b>',
    ' · <b>{n}</b> applicable here':
        ' · <b>{n}</b> betreffen diesen Host',
    ' · {n} possible': ' · {n} möglich',
    ' · {n} already fixed':
        ' · {n} bereits behoben',
    ' · {n} n/a by host config':
        ' · {n} nicht betroffen (Konfiguration)',
    ' · {n} n/a for this release':
        ' · {n} nicht betroffen (Release)',
    " · <b style='color:#b8860b'>{n}</b> not checked":
        " · <b style='color:#b8860b'>{n}</b> nicht geprüft",
    " · {n} not checked": " · {n} nicht geprüft",
    "<br><b style='color:#b8860b'>CVE cache not writable ({dir})</b> — run as root or set "
    "XDG_CACHE_HOME; 'not checked' CVEs will not resolve":
        "<br><b style='color:#b8860b'>CVE-Cache nicht beschreibbar ({dir})</b> — als root "
        'ausführen oder XDG_CACHE_HOME setzen; nicht geprüfte CVEs werden sonst nicht aufgelöst',
    '· (cached snapshot)':
        '· (zwischengespeicherter Stand)',
    'Name-matched against software on this host, then cross-checked against installed versions '
    'via Ubuntu security data: <b>applicable</b> = affected and not yet patched on this host, '
    '<b>fixed</b> = already at/after the fixed version, <b>possible</b> = looked up, but no '
    'installed package for this release to judge (treat as name-level only), <b>unchecked</b> '
    '= the lookup did not complete this run (network or time budget) — re-run to resolve, '
    '<b>n/a (config)</b> = exploitable only under a configuration this host does not have '
    "(reason shown), <b>n/a (release)</b> = Ubuntu's data shows it cannot affect this release, "
    'e.g. fixed upstream before this kernel series (reason shown; listed separately below).':
        'Über den Namen mit der Software dieses Hosts abgeglichen und dann anhand der '
        'Ubuntu-Sicherheitsdaten mit den installierten Versionen geprüft: <b>betroffen</b> = '
        'verwundbar und auf diesem Host noch nicht gepatcht, <b>behoben</b> = bereits auf oder '
        'nach der korrigierten Version, <b>möglich</b> = nachgeschlagen, aber kein '
        'installiertes Paket dieses Release zum Beurteilen (nur als Namenstreffer werten), '
        '<b>nicht geprüft</b> = die Abfrage wurde in diesem Lauf nicht fertig (Netzwerk oder '
        'Zeitbudget) — erneut ausführen, <b>n. z. (Konfiguration)</b> = nur mit einer '
        'Konfiguration ausnutzbar, die dieser Host nicht hat (Grund angegeben), <b>n. z. '
        '(Release)</b> = laut Ubuntu-Daten betrifft es dieses Release nicht, z. B. schon vor '
        'dieser Kernel-Serie upstream behoben (Grund angegeben; unten getrennt aufgeführt).',
    'Matched by product name against software detected on this host. This flags '
    '<em>possible</em> exposure — confirm version-level applicability for each CVE before '
    'acting.':
        'Über den Produktnamen mit der auf diesem Host erkannten Software abgeglichen. Das '
        'zeigt eine <em>mögliche</em> Gefährdung — vor dem Handeln für jede CVE die Version '
        'prüfen.',
    'CVE':
        'CVE',
    'Status':
        'Status',
    'Vendor/Product':
        'Hersteller/Produkt',
    'Name':
        'Name',
    'Added':
        'Hinzugefügt',
    'No matches.':
        'Keine Treffer.',
    '{n} n/a for this release (Ubuntu data)':
        '{n} nicht betroffen für dieses Release (Ubuntu-Daten)',
    'applicable':
        'betroffen',
    'fixed':
        'behoben',
    'possible':
        'möglich',
    'unchecked':
        'nicht geprüft',
    'n/a (config)':
        'n. z. (Konfiguration)',
    'n/a (release)':
        'n. z. (Release)',
    'n/a on this host':
        'auf diesem Host nicht zutreffend',
    'why':
        'Grund',
    'Attack sources':
        'Angriffsquellen',
    "firewall drops <span style='font-size:12px'>({window})</span>: evidence blocklist "
    '<b>{evidence}</b> packets{evidence_size} · operator CIDR blocks <b>{cidr}</b> '
    'packets{cidr_size} · total <b>{total}</b> packets':
        "Firewall verwirft <span style='font-size:12px'>({window})</span>: Beweis-Sperrliste "
        '<b>{evidence}</b> Pakete{evidence_size} · CIDR-Sperren des Betreibers <b>{cidr}</b> '
        'Pakete{cidr_size} · insgesamt <b>{total}</b> Pakete',
    '({n} entry)':
        '({n} Eintrag)',
    '({n} entries)':
        '({n} Einträge)',
    'since last ruleset load':
        'seit dem letzten Laden des Regelsatzes',
    'since {start} UTC':
        'seit {start} UTC',
    '{label}, {span}':
        '{label}, {span}',
    '{n} h':
        '{n} Std.',
    '{n} days':
        '{n} Tage',
    '<b>⚠ kevward firewall not loaded</b> — the blocklist is in use on this host but table '
    '<code>inet kevward</code> is absent, so no IPs are being blocked. Run <code>sudo kevward '
    'firewall apply --yes</code> (after a reinstall: <code>sudo kevward setup '
    '--restore</code>).':
        '<b>⚠ kevward-Firewall nicht geladen</b> — auf diesem Host wird die Sperrliste '
        'verwendet, aber die Tabelle <code>inet kevward</code> fehlt, daher wird keine IP '
        'gesperrt. <code>sudo kevward firewall apply --yes</code> ausführen (nach einer '
        'Neuinstallation: <code>sudo kevward setup --restore</code>).',
    'firewall drops: <b>not loaded</b>':
        'Firewall verwirft: <b>nicht geladen</b>',
    'fail2ban bans — currently banned: <span class="kpi">{live}</span> · unique offenders '
    'seen: <b>{unique}</b>':
        'fail2ban-Sperren — aktuell gesperrt: <span class="kpi">{live}</span> · bisherige '
        'Angreifer: <b>{unique}</b>',
    'No fail2ban history found.':
        'Keine fail2ban-Historie gefunden.',
    'sshd auth failures — sources: <b>{sources}</b> · attempts: <b>{attempts}</b>':
        'sshd-Anmeldefehler — Quellen: <b>{sources}</b> · Versuche: <b>{attempts}</b>',
    'No sshd auth failures found.':
        'Keine sshd-Anmeldefehler gefunden.',
    '(all rotated auth logs, {span})':
        '(alle rotierten Auth-Logs, {span})',
    'last 24h: <b>{n24}</b> attempts from <b>{s24}</b> sources{vs} · last 7d: <b>{n7}</b>':
        'letzte 24 Std.: <b>{n24}</b> Versuche von <b>{s24}</b> Quellen{vs} · letzte 7 Tage: '
        '<b>{n7}</b>',
    'Host compromise indicators (audit)':
        'Anzeichen einer Kompromittierung (audit)',
    'Read-only scan for a post-intrusion\n    foothold — reverse SSH / tunnels, reverse-shell '
    'or bind-backdoor sockets, and\n    persistence (ld.so.preload, cron, systemd units, rc, '
    'authorized_keys). These\n    flag <em>possible</em> indicators to review, not confirmed '
    'compromise; run as\n    root for full visibility.':
        'Schreibgeschützte Suche nach einem Brückenkopf nach einem Eindringen — Reverse-SSH / '
        'Tunnel, Reverse-Shell- oder Bind-Backdoor-Sockets und Persistenz (ld.so.preload, '
        'cron, systemd-Units, rc, authorized_keys). Angezeigt werden <em>mögliche</em> '
        'Indikatoren zur Prüfung, keine bestätigte Kompromittierung; für volle Sicht als root '
        'ausführen.',
    'Indicator':
        'Indikator',
    'Detail':
        'Detail',
    'No compromise indicators found.':
        'Keine Anzeichen einer Kompromittierung gefunden.',
    '{line} — matched <code>[audit] allowed_outbound</code>':
        '{line} — passt zu <code>[audit] allowed_outbound</code>',
    '{line} — configured in <code>[audit] allowed_outbound</code>':
        '{line} — in <code>[audit] allowed_outbound</code> eingetragen',
    '{line} — matched <code>[audit] allowed_forced_commands</code>':
        '{line} — passt zu <code>[audit] allowed_forced_commands</code>',
    '{line} — configured in <code>[audit] allowed_forced_commands</code>':
        '{line} — in <code>[audit] allowed_forced_commands</code> eingetragen (kein Treffer)',
    # --- PQC Compass (#356) ---
    "Post-quantum cryptography (PQC Compass)": "Post-Quanten-Kryptografie (PQC Compass)",
    "The last PQC Compass run failed: {error}":
        "Der letzte Lauf von PQC Compass ist fehlgeschlagen: {error}",
    "PQC Compass {version} writes a format this kevward does not read "
    "(schema {schema}); update kevward.":
        "PQC Compass {version} schreibt ein Format, das dieses kevward nicht liest "
        "(Schema {schema}); bitte kevward aktualisieren.",
    "PQC Compass {version}, {generated}": "PQC Compass {version}, {generated}",
    "L0: broken by a quantum computer and urgent (exposed long-lived keys)":
        "L0: durch Quantencomputer gebrochen und dringend (exponierte langlebige Schlüssel)",
    "earliest {when}": "frühestens {when}",
    "Next steps:": "Nächste Schritte:",
    "since the previous run: {resolved} resolved · {new} new · {improved} improved":
        "seit dem letzten Lauf: {resolved} gelöst · {new} neu · {improved} verbessert",
    # --- #371 / #372 ---
    "only after updates this host's settings leave out of apply":
        "nur nach Updates, die die Einstellungen dieses Hosts beim Einspielen auslassen",
    "all rotated logs{span}: top sources": "alle rotierten Logs{span}: häufigste Quellen",
    "last 24 h: <b>{n}</b> ban events from <b>{s}</b> IPs":
        "letzte 24 h: <b>{n}</b> Sperren von <b>{s}</b> IPs",
    "No bans in the last 24 h.": "Keine Sperren in den letzten 24 h.",
    "No sshd auth failures in the last 24 h.":
        "Keine sshd-Anmeldefehler in den letzten 24 h.",
    "banned now is 0 because short bans have already expired":
        "derzeit 0 gesperrt, weil kurze Sperren schon abgelaufen sind",
    "ban permanent": "Sperre dauerhaft",
    "ban {span}": "Sperre {span}",
    "{n} failures in {span}": "{n} Fehlversuche in {span}",
    "{n} d": "{n} T",
    "{n} min": "{n} min",
    "{n} s": "{n} s",
    # --- #376 ---
    "(previous report at {at}: {before}, {change})":
        "(vorheriger Bericht {at}: {before}, {change})",
    # --- #390 allowed outbound ---
    "{proc} is running, no connection at scan time":
        "{proc} läuft, keine Verbindung zum Prüfzeitpunkt",
    "no {proc} process found": "kein {proc}-Prozess gefunden",
    "rules: {rules}; no matching connection at scan time":
        "Regeln: {rules}; keine passende Verbindung zum Prüfzeitpunkt",
    "no match: {rules}": "kein Treffer: {rules}",
    # --- #393 ssh-gate sources ---
    "NEW source: {kinds} via ssh-gate from {src}{host}{key} — {n} operation(s) {span}{jobs}":
        "NEUE Quelle: {kinds} über ssh-gate von {src}{host}{key} — {n} Vorgang/Vorgänge "
        "{span}{jobs}",
    "NEW source: {kinds} via ssh-gate from {src}{host}{key} — {n} operation(s) {span}{jobs}"
    ", and it exempted itself from fail2ban":
        "NEUE Quelle: {kinds} über ssh-gate von {src}{host}{key} — {n} Vorgang/Vorgänge "
        "{span}{jobs}, und sie hat sich selbst von fail2ban ausgenommen",
    "{kinds} via ssh-gate from {src}{host}, a source this host does not know{key} — "
    "{n} operation(s) {span}{jobs}":
        "{kinds} über ssh-gate von {src}{host}, einer diesem Host unbekannten Quelle{key} — "
        "{n} Vorgang/Vorgänge {span}{jobs}",
    "(report {h} h earlier, at {at}: {before}, {change})":
        "(Bericht von vor {h} h, {at}: {before}, {change})",
    "network": "über das Netzwerk",
    "adjacent": "angrenzendes Netz",
    "local": "lokal",
    "physical": "physischer Zugang",
    "Ubuntu priority {p}": "Ubuntu-Priorität {p}",
    "negligible": "vernachlässigbar",
    "up {up}; ": "läuft seit {up}; ",
    "TCP sockets: {socks}": "TCP-Sockets: {socks}",
    "{n} re-keyed after upgrade {old} → {new}": "{n} nach dem Update {old} → {new} neu zugeordnet",
    "apt by hand": "apt von Hand",
    "{title} (installed: {source}, {when})": "{title} (eingespielt: {source}, {when})",
    "resolved by updates: {items}": "durch Updates behoben: {items}",
    " (+{n})": " (+{n})",
    "published mitigation ({src}, as published)": "veröffentlichte Abhilfe ({src}, Originaltext)",
    "no USN published yet; security update from {pocket}":
        "noch keine USN veröffentlicht; Sicherheitsupdate aus {pocket}",
    "CVEs from the package changelog: {cves}": "CVEs laut Paket-Changelog: {cves}",
    " · about <b>{n}</b> per 24 h": " · etwa <b>{n}</b> pro 24 h",
    "related Ubuntu notice (for Ubuntu's own build): {link}":
        "zugehörige Ubuntu-Meldung (für Ubuntus eigenen Build): {link}",
}

CATALOGS: dict[str, dict[str, str]] = {"ja": JA, "de": DE}

# Extra CSS font fallback per language (system fonts only; nothing fetched).
FONT_FALLBACK = {
    "ja": '"Hiragino Sans","Hiragino Kaku Gothic ProN","Yu Gothic UI","Noto Sans JP",'
          "Meiryo,",
}


def normalize(lang: str | None) -> str:
    """'ja_JP.UTF-8' / 'JA' -> 'ja'; unknown -> ValueError. None/'' -> default."""
    if not lang:
        return DEFAULT_LANG
    code = str(lang).strip().lower().replace("-", "_").split(".", 1)[0].split("_", 1)[0]
    if code not in SUPPORTED:
        raise ValueError(f"unsupported report language {lang!r} (use one of: "
                         f"{', '.join(SUPPORTED)})")
    return code


def translator(lang: str | None) -> Translator:
    """``t(msg, **values)``: the catalog's text for ``msg`` (or ``msg`` itself),
    formatted with ``values``. English is the identity, so default output is
    unchanged."""
    catalog = CATALOGS.get(normalize(lang), {})

    def t(msg: str, **values) -> str:
        text = catalog.get(msg, msg)
        return text.format(**values) if values else text

    return t
