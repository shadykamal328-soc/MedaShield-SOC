# Unused, Duplicate, or Review-Only Files

No files were deleted.

## Duplicate or legacy roots

- `sentraiq_dashboard_api_full/`: original source tree remained in place because the first move hit locked files and the project is not a Git repository.
- `SentraIQ_full_clone_handoff_20260525_175122/`: older handoff/archive copy. It appears duplicative of the active application and should be reviewed before removal.

## Generated or runtime-heavy folders

- `frontend/node_modules/` and `frontend/.next/`: generated frontend dependency/build folders, ignored by `.gitignore`.
- `backend/Final_Project_moved_to_ml-model_source_copy/`: retained copy of the old ML folder after `ml-model/` was created. Review before deleting because one dataset file was locked during the first move attempt.
- `backend/runtime/`, `backend/errors/`, `backend/reports/`, `backend/persistence/`: runtime outputs and historical operational data. They are ignored or should be reviewed before cleanup.
- `backend/backups/`: old backup files that may contain duplicate code.

## Scripts kept in backend intentionally

- `backend/start_system.bat`, `backend/restart_system.bat`, `backend/stop_system.bat`, and `backend/system_launcher.py` currently assume they live beside backend runtime files. Moving them to `scripts/` would require rewriting their path logic.
