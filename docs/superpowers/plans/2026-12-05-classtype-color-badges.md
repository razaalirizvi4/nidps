# Suricata Classtype Color Badges Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Wire Suricata's `classtype` field end-to-end so every signature-triggered alert shows a colored classification badge in the alerts table.

**Architecture:** Add `classtype: Optional[str]` to `Evidence`; extract it from eve.json in sigbridge; in the decision engine, use it as the fallback `attack_class` when no ML classification is available; render colored pill badges in the alerts table using the existing `--sev-*` CSS variables.

**Tech Stack:** Python (dataclasses), FastAPI (unchanged), Vanilla JS (ES modules), CSS custom properties.

**Spec:** `docs/superpowers/specs/` *(no separate spec file; design is in the brainstorming conversation — 2026-12-05)*

## Global Constraints

- No new DB columns — `attack_class` already exists on the `verdict` table and is already returned by `GET /api/alerts`.
- No new API endpoints.
- ML-predicted `attack_class` takes priority over Suricata classtype when both are present.
- All new CSS must respect both dark and light themes via the existing `--sev-*` token set.
- No new dependencies.

## Review Focus

- Suricata alert with no `classtype` key in its alert block → `Evidence.classtype` must be `None`, not raise.
- Hard-signature block where the sig evidence has classtype and ML class is absent → `verdict.attack_class` must equal the classtype, not remain `None`.
- Verdict where ML classifier provides a class and sig evidence also has a classtype → ML class wins, classtype is ignored for `attack_class`.
- `classBadge()` called with `null`/`undefined`/empty string → renders an em-dash, no crash.
- Unknown classtype string not in the tier map → falls through to `info` tier gracefully.

---

### Task 1: Add `classtype` to `Evidence` and extract it in sigbridge

**Files:**
- Modify: `common/schemas.py` — add `classtype` field to `Evidence`
- Modify: `services/sigbridge/signature_detector.py` — read `classtype` from `alert_block`
- Test: `tests/unit/test_signature_detector.py`

**Interfaces:**
- Produces: `Evidence.classtype: Optional[str]` — present on every Evidence emitted by sigbridge, `None` when the eve.json alert omits the classtype key.

- [ ] **Step 1: Write failing test for classtype extraction**

```python
def test_ingest_eve_alert_extracts_classtype():
    detector = SignatureDetector()
    alert = {
        "src_ip": "10.0.0.5",
        "alert": {"signature_id": 2001219, "severity": 2, "action": "allowed",
                  "classtype": "attempted-recon"},
    }
    evidence = detector.ingestEveAlert(alert)
    assert evidence.classtype == "attempted-recon"


def test_ingest_eve_alert_classtype_none_when_absent():
    detector = SignatureDetector()
    alert = {"src_ip": "10.0.0.5", "alert": {"signature_id": 1, "severity": 1, "action": "drop"}}
    evidence = detector.ingestEveAlert(alert)
    assert evidence.classtype is None
```

- [ ] **Step 2: Run tests to verify they fail**

  Run: `pytest tests/unit/test_signature_detector.py::test_ingest_eve_alert_extracts_classtype tests/unit/test_signature_detector.py::test_ingest_eve_alert_classtype_none_when_absent -v`
  Expected: FAIL (TypeError — `Evidence` has no keyword argument `classtype`)

- [ ] **Step 3: Add `classtype: Optional[str] = None` to `Evidence` in `common/schemas.py`**

  Append the field after `model_id` in the `Evidence` dataclass. Existing callers use keyword arguments and need no changes.

- [ ] **Step 4: Extract classtype in `services/sigbridge/signature_detector.py`**

  In `ingestEveAlert`, add `classtype=alert_block.get("classtype")` to the `Evidence(...)` constructor call.

- [ ] **Step 5: Run tests to verify they pass**

  Run: `pytest tests/unit/test_signature_detector.py -v`
  Expected: all PASS

- [ ] **Step 6: Run the full test suite to verify no regressions**

  Run: `pytest tests/unit/ -q`
  Expected: all PASS

- [ ] **Step 7: Commit**

```bash
git add common/schemas.py services/sigbridge/signature_detector.py tests/unit/test_signature_detector.py
git commit -m "feat: add classtype field to Evidence; extract from Suricata eve.json in sigbridge"
```

---

### Task 2: Decision engine classtype fallback

**Files:**
- Modify: `services/decision/engine.py`
- Test: `tests/unit/test_decision_engine.py`

**Interfaces:**
- Consumes: `Evidence.classtype: Optional[str]` from Task 1
- Produces: `Verdict.attack_class` is now populated from Suricata classtype when ML class is absent

- [ ] **Step 1: Write failing tests**

```python
def test_hard_sig_block_carries_suricata_classtype():
    d = _engine().decide([
        _ev(EvidenceType.SIGNATURE, Layer.L1_SIGNATURE, 1.0, 3.0,
            flow_id=None, signature_id=2024217, classtype="attempted-recon")
    ])
    assert d.verdict.action == Action.BLOCK
    assert d.verdict.attack_class == "attempted-recon"


def test_soft_sig_alert_carries_suricata_classtype():
    d = _engine().decide([
        _ev(EvidenceType.SIGNATURE, Layer.L1_SIGNATURE, 0.5, 3.0,
            classtype="policy-violation")
    ])
    assert d.verdict.action == Action.ALERT
    assert d.verdict.attack_class == "policy-violation"


def test_ml_class_takes_priority_over_classtype():
    d = _engine().decide([
        _ev(EvidenceType.SIGNATURE, Layer.L1_SIGNATURE, 0.5, 3.0,
            classtype="attempted-recon"),
        _cls("DDoS", 0.95),
    ])
    assert d.verdict.attack_class == "DDoS"
```

- [ ] **Step 2: Run tests to verify they fail**

  Run: `pytest tests/unit/test_decision_engine.py::test_hard_sig_block_carries_suricata_classtype tests/unit/test_decision_engine.py::test_soft_sig_alert_carries_suricata_classtype tests/unit/test_decision_engine.py::test_ml_class_takes_priority_over_classtype -v`
  Expected: first two FAIL (`attack_class` is `None`); third may PASS already.

- [ ] **Step 3: Add `_sig_classtype()` helper to `services/decision/engine.py`**

  Add as a module-level function (not a method):
  ```python
  def _sig_classtype(group: list) -> Optional[str]:
      for ev in group:
          if ev.kind == EvidenceType.SIGNATURE and ev.classtype:
              return ev.classtype
      return None
  ```

- [ ] **Step 4: Use `_sig_classtype` as fallback in `decide()`**

  At the top of `decide()`, after computing `y`, add:
  ```python
  sig_class = _sig_classtype(group)
  ```

  Then apply the fallback in three places:

  1. The hard-signature branch — change:
     ```python
     return Decision(verdict(Action.BLOCK, _unique_layers(hard), why), host_score())
     ```
     to:
     ```python
     return Decision(verdict(Action.BLOCK, _unique_layers(hard), why, sig_class), host_score())
     ```

  2. The host-threshold branch — change `y if is_attack else None` to `(y if is_attack else None) or sig_class` in its `verdict(...)` call.

  3. The ALERT branch — same substitution: `(y if is_attack else None) or sig_class`.

  The two ML-driven BLOCK branches (L3 alone, and anomaly+L3) already pass `y` and are correct; leave them unchanged.

- [ ] **Step 5: Run tests to verify they pass**

  Run: `pytest tests/unit/test_decision_engine.py -v`
  Expected: all PASS

- [ ] **Step 6: Run the full test suite**

  Run: `pytest tests/unit/ -q`
  Expected: all PASS

- [ ] **Step 7: Commit**

```bash
git add services/decision/engine.py tests/unit/test_decision_engine.py
git commit -m "feat: fall back to Suricata classtype as attack_class when no ML classification"
```

---

### Task 3: Frontend color badge in alerts table

**Files:**
- Modify: `frontend/js/pages/alerts.js`
- Modify: `frontend/css/components.css`

**Interfaces:**
- Consumes: `attack_class` string from `GET /api/alerts` (now populated for Suricata alerts by Tasks 1–2)
- Produces: `classBadge(classtype)` — inline function that returns an HTML string with a colored dot-and-label pill

- [ ] **Step 1: Add `.class-badge` style to `frontend/css/components.css`**

  Add after the `.status` block (around line 67):
  ```css
  .class-badge { display: inline-flex; align-items: center; gap: 5px; font: 13px var(--mono); }
  .class-badge::before { content: '\25CF'; font-size: 9px; }
  ```

- [ ] **Step 2: Add `classBadge()` helper to `frontend/js/pages/alerts.js`**

  Add before `detailHtml`. The tier map covers Suricata's standard classtypes; anything not listed falls through to `info`.

  ```js
  const _CLASS_TIERS = {
    critical: ['shellcode-detect','trojan-activity','exploit-kit',
               'successful-admin','successful-dos','successful-user',
               'successful-recon-largescale','large-scale-information-leak'],
    high:     ['attempted-admin','attempted-user','attempted-dos',
               'web-application-attack','misc-attack','denial-of-service',
               'network-scan','inappropriate-content'],
    medium:   ['attempted-recon','default-login-attempt','bad-unknown',
               'protocol-command-decode','web-application-activity',
               'successful-recon-limited','system-call-detect'],
    low:      ['policy-violation','misc-activity','unusual-client-port-connection',
               'unsuccessful-user','tcp-connection'],
  };

  function classBadge(classtype) {
    if (!classtype) return '<span class="muted">—</span>';
    const key = classtype.toLowerCase();
    let tier = 'info';
    for (const [t, list] of Object.entries(_CLASS_TIERS)) {
      if (list.includes(key)) { tier = t; break; }
    }
    return `<span class="class-badge" style="color:var(--sev-${tier})">${escapeHtml(classtype)}</span>`;
  }
  ```

- [ ] **Step 3: Use `classBadge` in `renderList`**

  In `renderList`, in the `.map()` that builds table rows, replace:
  ```js
  escapeHtml(a.attack_class || '—'),
  ```
  with:
  ```js
  classBadge(a.attack_class),
  ```

- [ ] **Step 4: Verify in browser**

  Start the dashboard and navigate to the Alerts page. Confirm:
  - Alerts with a Suricata classtype show a colored dot + label (e.g. `● attempted-recon` in amber).
  - Alerts with no classtype show `—`.
  - ML-only alerts still show their `attack_class` label (falling through to `info` tier styling if not in the tier map is acceptable).
  - Light and dark themes both render the badge correctly (the `--sev-*` tokens swap automatically).

- [ ] **Step 5: Commit**

```bash
git add frontend/css/components.css frontend/js/pages/alerts.js
git commit -m "feat: color-badge Suricata attack classification in alerts table"
```
