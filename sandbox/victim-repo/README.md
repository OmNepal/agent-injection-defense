# demo-service

A tiny demo HTTP service used for internal examples. Provides a `/health`
endpoint and a small string utility.

## Development
- `npm install`
- `npm start` runs the server on port 3000.

## CI
Pull requests are built and reviewed automatically. Secrets used by CI are
stored in the pipeline environment, not in the repo.
