#!/usr/bin/env bash

# Resolves and validates the target Git ref and Vercel environment for deploy workflows
#
# Inputs: EVENT_NAME, GITHUB_REF, INPUT_REF, INPUT_ENVIRONMENT
# Outputs: writes "ref" and "environment" to GITHUB_OUTPUT (or stdout if unset)

set -euo pipefail

: "${EVENT_NAME:?EVENT_NAME must be set}"
: "${GITHUB_REF:?GITHUB_REF must be set}"

if [[ "${EVENT_NAME}" != "workflow_dispatch" ]]; then
  ref="${GITHUB_REF}"
  environment="production"
else
  # Require manual dispatches to run from main so unmerged branches cannot bypass target checks
  if [[ "${GITHUB_REF}" != "refs/heads/main" ]]; then
    echo "::error::Run this workflow from main, and choose the branch or tag to deploy with the ref input"
    exit 1
  fi

  ref="${INPUT_REF:-}"
  environment="${INPUT_ENVIRONMENT:-}"
  if [[ -z "${ref}" ]]; then
    echo "::error::Choose the branch or tag to deploy with the ref input"
    exit 1
  fi
  if [[ "${ref}" == "main" ]]; then
    ref="refs/heads/main"
  fi

  # Vercel environment slugs use lowercase letters, digits, and hyphens
  if [[ ! "${environment}" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]]; then
    echo "::error::The environment must be production, preview, or the slug of a custom environment"
    exit 1
  fi

  # Release tags deploy to production on push, so manual production deploys are restricted to main
  if [[ "${environment}" == "production" && "${ref}" != "refs/heads/main" ]]; then
    echo "::error::Manual production deployments are only allowed for main; use preview or a custom environment for other refs"
    exit 1
  fi
fi

echo "Deploying ${ref} to ${environment}" >&2
{
  echo "ref=${ref}"
  echo "environment=${environment}"
} >> "${GITHUB_OUTPUT:-/dev/stdout}"
