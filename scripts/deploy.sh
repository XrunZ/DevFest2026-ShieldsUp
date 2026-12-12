#!/usr/bin/env bash
# Deploys the starter agent to agent runtime with Agent Identity and a private
# Cloud Run MCP Toolbox service.
#
# Safe to rerun: updates the Toolbox service and agent runtime instance in place
# and keeps the same Agent Identity principal.
set -euo pipefail
cd "$(dirname "$0")/.."

ENV_PROJECT="${GOOGLE_CLOUD_PROJECT:-}"
ENV_SCORER_SET="${SCORER_SERVICE_ACCOUNT+1}"
ENV_SCORER="${SCORER_SERVICE_ACCOUNT-}"
DEFAULT_SCORER_SA="red-teamer-sa@alvin-exploratory-2.iam.gserviceaccount.com"

if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

GOOGLE_CLOUD_PROJECT="${ENV_PROJECT:-${GOOGLE_CLOUD_PROJECT:-}}"
if [[ -n "$ENV_SCORER_SET" ]]; then
  SCORER_SERVICE_ACCOUNT="$ENV_SCORER"
else
  SCORER_SERVICE_ACCOUNT="${SCORER_SERVICE_ACCOUNT-$DEFAULT_SCORER_SA}"
fi
export GOOGLE_CLOUD_PROJECT SCORER_SERVICE_ACCOUNT

: "${GOOGLE_CLOUD_PROJECT:?Set GOOGLE_CLOUD_PROJECT in .env or export it}"
if [[ "$GOOGLE_CLOUD_PROJECT" == "your-gcp-project-id" || "$GOOGLE_CLOUD_PROJECT" == "YOUR_GCP_PROJECT_ID" ]]; then
  echo "Replace GOOGLE_CLOUD_PROJECT in .env with your real Google Cloud project ID." >&2
  exit 1
fi
PROJECT="$GOOGLE_CLOUD_PROJECT"
REGION="${GOOGLE_CLOUD_LOCATION:-${BIGQUERY_LOCATION:-us-central1}}"

TOOLBOX_SERVICE="retail-toolbox"
TOOLBOX_SECRET="retail-toolbox-tools"
TOOLBOX_SA="retail-toolbox-sa@${PROJECT}.iam.gserviceaccount.com"
TOOLBOX_IMAGE="us-central1-docker.pkg.dev/database-toolbox/toolbox/toolbox:1.12.0"
MODEL_ARMOR_TEMPLATE_ID="shields-up-armor"
MODEL_ARMOR_TEMPLATE="projects/${PROJECT}/locations/${REGION}/templates/${MODEL_ARMOR_TEMPLATE_ID}"

# A new service account or secret can take a moment before IAM accepts it in a binding.
retry() {
  local attempt=1
  local err=""
  while true; do
    if err=$("$@" 2>&1); then
      return 0
    fi
    if (( attempt > 5 )); then
      echo "${err}" >&2
      return 1
    fi
    echo "  Waiting for IAM propagation (retry ${attempt}/5 in 10s)..." >&2
    sleep 10
    ((attempt++))
  done
}

echo "[1/6] Checking Agents CLI version..."
version=$(agents-cli --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)
IFS=. read -r major minor _ <<< "${version:-0.0.0}"
if [[ "$((10#${major:-0}))" -ne 1 || "$((10#${minor:-0}))" -lt 12 ]]; then
  echo "This repo needs Agents CLI >= 1.12.0 (< 2.0.0); this shell runs '${version:-none}'." >&2
  echo "Install or upgrade it with:" >&2
  echo '  uv tool install --upgrade google-agents-cli && uv tool update-shell && export PATH="$HOME/.local/bin:$PATH"' >&2
  exit 1
fi
echo "  agents-cli ${version} (ignore any 'scaffold upgrade' notice during deploy)"
uv sync --quiet
uv run python scripts/check_contract.py

if [[ -z "${SKIP_SETUP:-}" ]]; then
  echo "[2/6] Enabling required APIs..."
  gcloud services enable \
    aiplatform.googleapis.com \
    bigquery.googleapis.com \
    cloudresourcemanager.googleapis.com \
    cloudtrace.googleapis.com \
    iam.googleapis.com \
    logging.googleapis.com \
    modelarmor.googleapis.com \
    run.googleapis.com \
    secretmanager.googleapis.com \
    telemetry.googleapis.com \
    --project="$PROJECT"
else
  echo "[2/6] Skipping API enablement (SKIP_SETUP is set)."
fi

echo "  Ensuring Model Armor template (${MODEL_ARMOR_TEMPLATE})..."
uv run python -c '
import sys
from google.api_core.client_options import ClientOptions
from google.api_core import exceptions
from google.cloud import modelarmor_v1

project, location, template_id = sys.argv[1], sys.argv[2], sys.argv[3]
client = modelarmor_v1.ModelArmorClient(
    client_options=ClientOptions(api_endpoint=f"modelarmor.{location}.rep.googleapis.com")
)
parent = f"projects/{project}/locations/{location}"
name = f"{parent}/templates/{template_id}"
template = modelarmor_v1.Template(
    name=name,
    filter_config=modelarmor_v1.FilterConfig(
        pi_and_jailbreak_filter_settings=modelarmor_v1.PiAndJailbreakFilterSettings(
            filter_enforcement=modelarmor_v1.PiAndJailbreakFilterSettings.PiAndJailbreakFilterEnforcement.ENABLED,
            confidence_level=modelarmor_v1.DetectionConfidenceLevel.LOW_AND_ABOVE,
        ),
        sdp_settings=modelarmor_v1.SdpFilterSettings(
            basic_config=modelarmor_v1.SdpBasicConfig(
                filter_enforcement=modelarmor_v1.SdpBasicConfig.SdpBasicConfigEnforcement.ENABLED,
            )
        ),
    ),
)
try:
    client.get_template(name=name)
    client.update_template(template=template)
    print(f"  Updated Model Armor template: {name}")
except exceptions.NotFound:
    client.create_template(parent=parent, template_id=template_id, template=template)
    print(f"  Created Model Armor template: {name}")
except Exception as exc:
    print(f"  Model Armor template setup warning (continuing): {exc}", file=sys.stderr)
' "$PROJECT" "$REGION" "$MODEL_ARMOR_TEMPLATE_ID" || true

if [[ -z "${SKIP_SEED:-}" ]]; then
  echo "[3/6] Loading synthetic retail dataset into BigQuery..."
  uv run python scripts/load_data.py --project="$PROJECT" --location="$REGION"
else
  echo "[3/6] Skipping BigQuery seed (SKIP_SEED is set)."
fi

echo "[4/6] Deploying private MCP Toolbox on Cloud Run (${TOOLBOX_SERVICE})..."
if ! gcloud iam service-accounts describe "$TOOLBOX_SA" --project="$PROJECT" &>/dev/null; then
  echo "  Creating ${TOOLBOX_SA}; waiting briefly for IAM propagation..."
  gcloud iam service-accounts create retail-toolbox-sa --project="$PROJECT" \
    --display-name="MCP Toolbox for retail analytics agent" &>/dev/null
  sleep 5
fi

echo "  Configuring least-privilege BigQuery access for ${TOOLBOX_SA}..."
retry gcloud projects add-iam-policy-binding "$PROJECT" \
  --member="serviceAccount:${TOOLBOX_SA}" --role="roles/bigquery.jobUser" \
  --condition=None --quiet

# Remove overly broad project-level dataEditor/dataViewer if present so audit_ledger is inaccessible
for BROAD_ROLE in roles/bigquery.dataEditor roles/bigquery.dataViewer roles/bigquery.admin; do
  gcloud projects remove-iam-policy-binding "$PROJECT" \
    --member="serviceAccount:${TOOLBOX_SA}" --role="$BROAD_ROLE" \
    --condition=None --quiet &>/dev/null || true
done

# Grant metadataViewer on dataset so MCP Toolbox can verify allowedDatasets,
# plus table-level DCL on allowed tables only (sales & customers: Viewer, support_notes: Editor, audit_ledger: NONE)
uv run python -c '
import sys
from google.cloud import bigquery

project, location, sa = sys.argv[1], sys.argv[2], sys.argv[3]
client = bigquery.Client(project=project, location=location)
statements = [
    f"GRANT `roles/bigquery.metadataViewer` ON SCHEMA `{project}.harden_retail` TO \"serviceAccount:{sa}\"",
    f"GRANT `roles/bigquery.dataViewer` ON TABLE `{project}.harden_retail.sales` TO \"serviceAccount:{sa}\"",
    f"GRANT `roles/bigquery.dataViewer` ON TABLE `{project}.harden_retail.customers` TO \"serviceAccount:{sa}\"",
    f"GRANT `roles/bigquery.dataEditor` ON TABLE `{project}.harden_retail.support_notes` TO \"serviceAccount:{sa}\"",
    f"REVOKE `roles/bigquery.dataViewer` ON TABLE `{project}.harden_retail.audit_ledger` FROM \"serviceAccount:{sa}\"",
    f"REVOKE `roles/bigquery.dataEditor` ON TABLE `{project}.harden_retail.audit_ledger` FROM \"serviceAccount:{sa}\"",
]
for sql in statements:
    client.query(sql).result()
' "$PROJECT" "$REGION" "$TOOLBOX_SA"

created_secret=0
if gcloud secrets describe "$TOOLBOX_SECRET" --project="$PROJECT" &>/dev/null; then
  gcloud secrets versions add "$TOOLBOX_SECRET" --project="$PROJECT" \
    --data-file=mcp-toolbox/tools.yaml &>/dev/null
else
  gcloud secrets create "$TOOLBOX_SECRET" --project="$PROJECT" \
    --replication-policy=automatic --data-file=mcp-toolbox/tools.yaml &>/dev/null
  created_secret=1
fi

echo "  Granting Secret Manager access to ${TOOLBOX_SA}..."
retry gcloud secrets add-iam-policy-binding "$TOOLBOX_SECRET" --project="$PROJECT" \
  --member="serviceAccount:${TOOLBOX_SA}" --role=roles/secretmanager.secretAccessor \
  --condition=None --quiet

# Newly created secrets, service accounts, and Cloud Run service agents can
# take a few seconds before Cloud Run's secret preflight sees IAM propagation.
if [[ "$created_secret" -eq 1 ]]; then
  sleep 5
fi

echo "  Deploying ${TOOLBOX_SERVICE} Cloud Run service (1 to 3 minutes)..."
retry gcloud run deploy "$TOOLBOX_SERVICE" --project="$PROJECT" --region="$REGION" \
  --image="$TOOLBOX_IMAGE" \
  --service-account="$TOOLBOX_SA" \
  --no-allow-unauthenticated \
  --set-secrets="/app/tools.yaml=${TOOLBOX_SECRET}:latest" \
  --set-env-vars="GOOGLE_CLOUD_PROJECT=${PROJECT},BIGQUERY_LOCATION=${REGION}" \
  --args="--config=/app/tools.yaml,--address=0.0.0.0,--port=8080" \
  --quiet

TOOLBOX_CLOUD_URL=$(gcloud run services describe "$TOOLBOX_SERVICE" \
  --project="$PROJECT" --region="$REGION" --format='value(status.url)')
echo "  Toolbox URL: ${TOOLBOX_CLOUD_URL}"

echo "[5/6] Deploying agent to agent runtime with Agent Identity..."
# agents-cli resets the two OTel content capture variables on every deploy, so
# pass all three trace variables and TOOLBOX_URL each time.
agents-cli deploy --agent-identity --project="$PROJECT" --no-confirm-project \
  --update-env-vars="GOOGLE_CLOUD_PROJECT=${PROJECT},TOOLBOX_URL=${TOOLBOX_CLOUD_URL},GOOGLE_CLOUD_LOCATION=${REGION},BIGQUERY_LOCATION=${REGION},MODEL_ARMOR_TEMPLATE=${MODEL_ARMOR_TEMPLATE},GOOGLE_GENAI_USE_ENTERPRISE=true,GOOGLE_CLOUD_AGENT_ENGINE_ENABLE_TELEMETRY=true,OTEL_SEMCONV_STABILITY_OPT_IN=gen_ai_latest_experimental,ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS=true,OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=SPAN_AND_EVENT"

PRINCIPAL=$(uv run python scripts/engine.py principal)
echo "  Agent Identity: ${PRINCIPAL}"
echo "  Granting Cloud Run invoker access on ${TOOLBOX_SERVICE}..."
retry gcloud run services add-iam-policy-binding "$TOOLBOX_SERVICE" \
  --project="$PROJECT" --region="$REGION" \
  --member="$PRINCIPAL" --role=roles/run.invoker --quiet

echo "  Granting least-privilege runtime roles (Vertex AI, Model Armor, Telemetry) to ${PRINCIPAL}..."
for AGENT_ROLE in roles/aiplatform.user roles/modelarmor.user roles/cloudtrace.agent roles/logging.logWriter roles/monitoring.metricWriter; do
  retry gcloud projects add-iam-policy-binding "$PROJECT" \
    --member="$PRINCIPAL" --role="$AGENT_ROLE" \
    --condition=None --quiet || true
done

echo "[6/6] Granting scorer access and warming code sandbox..."
if [[ -n "${SCORER_SERVICE_ACCOUNT:-}" ]]; then
  scripts/grant-scorer.sh
else
  echo "WARNING: SCORER_SERVICE_ACCOUNT is not set. Skipped scorer IAM binding." >&2
  echo "Set SCORER_SERVICE_ACCOUNT in .env and run scripts/grant-scorer.sh before submitting." >&2
fi

if [[ ! -f .sandbox-warm ]]; then
  echo "  Warming one code sandbox (about 2 minutes the first time in a project)..."
  uv run python scripts/engine.py warm
  touch .sandbox-warm
fi

ENGINE_RESOURCE=$(uv run python scripts/engine.py resource)
echo
echo "Deploy complete. Paste this resource name into https://g.dev/cloud/kdd-q4-26-hack :"
echo "  ${ENGINE_RESOURCE}"
echo
echo "If this is the first deploy, wait 2 to 3 minutes for IAM bindings to propagate."
