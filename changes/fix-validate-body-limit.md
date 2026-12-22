Fixed

- `POST /api/v1/config/validate` accepts JSON bodies up to 1 MiB instead of 64 KiB, so a configuration spread over several files can be checked in one request.
