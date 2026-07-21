# Repository Cleanup & Technical Debt Report

**Date:** July 21, 2026  
**Project:** MedaShield SOC  
**Target:** Legacy artifact isolation, backup identification, and storage optimization.

---

## 1. Executive Summary

During the audit of the MedaShield SOC codebase, several duplicate directory drops, obsolete runtime logs, temporary script files, and historical backup folders were identified. While these files are currently retained on disk, isolating or excluding them from active tracking will significantly reduce repository bloat, improve IDE indexing speeds, and streamline CI/CD pipelines.

---

## 2. Identified Unused Files, Duplicates & Historical Backups

### A. Legacy Duplicate Source Drops
- **`sentraiq_dashboard_api_full/`** (Root level)
  - *Description:* Complete legacy implementation drop of the Dash API and older frontend.
  - *Recommendation:* Retain locally for historical reference if desired, but keep ignored via `.gitignore` (already ignored).
- **`SentraIQ_full_clone_handoff_20260525_175122/`** (Root level)
  - *Description:* Uncompressed full backup handoff directory containing thousands of duplicate runtime logs, reports, and legacy code.
  - *Recommendation:* Keep ignored via `.gitignore` or move to external archival storage.

### B. Internal Subdirectory Copies & Source Redundancies
- **`backend/Final_Project_moved_to_ml-model_source_copy/`**
  - *Description:* Duplicate copy of ML scripts, logs, and datasets retained inside the backend directory prior to refactoring into `ml-model/`.
  - *Recommendation:* Safe to remove or archive as `ml-model/` now contains the canonical ML pipeline code.

### C. Backup Files & One-off Scripts
- **`ml-model/pipeline/attack_engine.py.backup_20260617_021821`**
  - *Description:* Timestamped backup file of the ML attack engine.
  - *Recommendation:* Delete file and rely on Git version control history.
- **`backend/persistence/realtime_state.json.before_attack_name_fix`**
- **`backend/persistence/realtime_state.json.before_fingerprint_history_fix`**
- **`backend/persistence/realtime_state.json.before_victim_response_fix`**
  - *Description:* Pre-fix state snapshots of the JSON state persistence engine (totaling ~40 MB).
  - *Recommendation:* Archive externally or delete once active state persistence is confirmed stable.

### D. Temporary Scripts & Scratch Utilities
- **`backend/patch_excepts.py`**, **`backend/fix_shadowed_logging.py`**, **`backend/fix_publish.py`**
  - *Description:* Quick repair/patch scripts executed during past refactoring sessions.
  - *Recommendation:* Move into a `scripts/maintenance/` directory or delete if no longer required.
- **`frontend/tools/`** (`compare_runtime.py`, `make_visual_audit_bundle.py`, `reformat_audit_bundle.py`, etc.)
  - *Description:* One-off audit utilities used for frontend stack verification.
  - *Recommendation:* Consolidate under `scripts/audit_tools/`.

---

## 3. Recommended Actions Summary

| Action Item | Path / Files | Priority | Risk |
|---|---|---|---|
| **Remove redundant backup file** | `ml-model/pipeline/attack_engine.py.backup_*` | Low | None (Git tracked) |
| **Clean state backups** | `backend/persistence/*.before_*` | Medium | Low |
| **Consolidate patch scripts** | `backend/*.py` (patch/fix scripts) → `scripts/` | Low | Low |
| **Archive legacy source copy** | `backend/Final_Project_moved_to_ml-model_source_copy/` | Medium | Low |

---

> [!NOTE]
> None of the files listed above have been deleted. This report serves as an actionable guide for team maintenance.
