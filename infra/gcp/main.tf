# goodfence CI Scoreboard: dedicated GCP project resources (fable_scoreboard_r2.md section 5, FABLE_CONSENT_LOCKED.md).
#
# Private inbox, private state, Workload Identity Federation entry condition, one scheduled settlement job, and a
# $10 budget alert. NOTHING here is applied by the release; a person runs `terraform apply` in a dedicated project
# after the security review (decision D7). A budget alert is not a hard cap.
#
# Not managed here: the project itself and its billing link (created by the owner), the Pages publication
# identity, and the settle image build. `settle_image` must be a digest-pinned image of services/scoreboard_settle.

terraform {
  required_version = ">= 1.6"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

variable "project_id" {
  type        = string
  description = "ID of the dedicated GCP project for the scoreboard."
}

variable "region" {
  type        = string
  description = "Region for the buckets, the Cloud Run Job and the scheduler."
  default     = "us-central1"
}

variable "billing_account" {
  type        = string
  description = "Billing account ID (XXXXXX-XXXXXX-XXXXXX) that pays for the project; the $10 budget alert is created on it."
  validation {
    condition     = can(regex("^[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}$", var.billing_account))
    error_message = "billing_account must look like 0123AB-4567CD-89EFAB."
  }
}

variable "released_workflow_shas" {
  type        = list(string)
  description = "Released commits of st-n/goodfence whose scoreboard workflows may enter (tags can move, commits cannot)."
  validation {
    condition     = length(var.released_workflow_shas) > 0 && alltrue([for s in var.released_workflow_shas : can(regex("^[0-9a-f]{40}$", s))])
    error_message = "released_workflow_shas must be a non-empty list of 40-character lowercase commit SHAs."
  }
}

variable "settle_image" {
  type        = string
  description = "Digest-pinned container image of services/scoreboard_settle, for example region-docker.pkg.dev/PROJECT/REPO/settle@sha256:..."
  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.settle_image))
    error_message = "settle_image must be pinned by digest (@sha256:<64 hex>)."
  }
}

locals {
  fixed_audience = "https://github.com/st-n/goodfence/scoreboard/v1/enter"
  sha_list       = join(", ", [for s in var.released_workflow_shas : "'${s}'"])

  # The entry condition: only our released scoreboard workflows, on GitHub-hosted runners, from a manual dispatch.
  attribute_condition = join(" && ", [
    "assertion.job_workflow_sha in [${local.sha_list}]",
    "assertion.job_workflow_ref.startsWith('st-n/goodfence/.github/workflows/scoreboard')",
    "assertion.runner_environment == 'github-hosted'",
    "assertion.event_name == 'workflow_dispatch'",
  ])

  inbox_name = "${var.project_id}-scoreboard-inbox"
  state_name = "${var.project_id}-scoreboard-state"
}

provider "google" {
  project = var.project_id
  region  = var.region
}

data "google_project" "this" {
  project_id = var.project_id
}

resource "google_project_service" "apis" {
  for_each = toset([
    "billingbudgets.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "cloudscheduler.googleapis.com",
    "iam.googleapis.com",
    "run.googleapis.com",
    "storage.googleapis.com",
    "sts.googleapis.com",
  ])
  service            = each.value
  disable_on_destroy = false
}

# ---------------------------------------------------------------------------------------------------------------------
# Storage. Both buckets are private (uniform access, public access prevention) with soft delete OFF and versioning
# OFF: the 7-day default soft delete would break the deletion promise.
# ---------------------------------------------------------------------------------------------------------------------

resource "google_storage_bucket" "inbox" {
  name                        = local.inbox_name
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  versioning {
    enabled = false
  }

  soft_delete_policy {
    retention_duration_seconds = 0
  }

  # Backup expiry: inbox files hold GitHub tokens, so they never outlive a day even if settlement stops.
  lifecycle_rule {
    condition {
      age = 1
    }
    action {
      type = "Delete"
    }
  }

  depends_on = [google_project_service.apis]
}

resource "google_storage_bucket" "state" {
  name                        = local.state_name
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  versioning {
    enabled = false
  }

  soft_delete_policy {
    retention_duration_seconds = 0
  }

  depends_on = [google_project_service.apis]
}

# ---------------------------------------------------------------------------------------------------------------------
# Workload Identity Federation: one fixed allowed audience; the subject is the repository ID (stays under 127 chars).
# ---------------------------------------------------------------------------------------------------------------------

resource "google_iam_workload_identity_pool" "github" {
  workload_identity_pool_id = "goodfence-scoreboard"
  display_name              = "goodfence scoreboard"
  description               = "GitHub Actions identities allowed to drop one file in the private inbox."
  depends_on                = [google_project_service.apis]
}

resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  display_name                       = "GitHub Actions"

  attribute_mapping = {
    "google.subject"                = "assertion.repository_id"
    "attribute.repository_id"       = "assertion.repository_id"
    "attribute.repository_owner_id" = "assertion.repository_owner_id"
  }
  attribute_condition = local.attribute_condition

  oidc {
    issuer_uri        = "https://token.actions.githubusercontent.com"
    allowed_audiences = [local.fixed_audience]
  }
}

# Submitters can only CREATE objects, and only under submit/ or delete/. No read, list, overwrite or delete.
resource "google_storage_bucket_iam_member" "submitters_create_only" {
  bucket = google_storage_bucket.inbox.name
  role   = "roles/storage.objectCreator"
  member = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/*"

  condition {
    title       = "submit-and-delete-prefixes-only"
    description = "Create files only under submit/ and delete/."
    expression  = "resource.name.startsWith('projects/_/buckets/${local.inbox_name}/objects/submit/') || resource.name.startsWith('projects/_/buckets/${local.inbox_name}/objects/delete/')"
  }
}

# ---------------------------------------------------------------------------------------------------------------------
# Settlement: one Cloud Run Job instance, 300 s timeout, started every 30 minutes by Cloud Scheduler.
# ---------------------------------------------------------------------------------------------------------------------

resource "google_service_account" "settle" {
  account_id   = "scoreboard-settle"
  display_name = "goodfence scoreboard settlement job"
  depends_on   = [google_project_service.apis]
}

resource "google_service_account" "scheduler" {
  account_id   = "scoreboard-scheduler"
  display_name = "goodfence scoreboard scheduler"
  depends_on   = [google_project_service.apis]
}

resource "google_storage_bucket_iam_member" "settle_inbox" {
  bucket = google_storage_bucket.inbox.name
  role   = "roles/storage.objectUser"
  member = "serviceAccount:${google_service_account.settle.email}"
}

resource "google_storage_bucket_iam_member" "settle_state" {
  bucket = google_storage_bucket.state.name
  role   = "roles/storage.objectUser"
  member = "serviceAccount:${google_service_account.settle.email}"
}

resource "google_cloud_run_v2_job" "settle" {
  name                = "scoreboard-settle"
  location            = var.region
  deletion_protection = false

  template {
    parallelism = 1
    task_count  = 1

    template {
      timeout         = "300s"
      max_retries     = 0
      service_account = google_service_account.settle.email

      containers {
        image = var.settle_image

        resources {
          limits = {
            cpu    = "1"
            memory = "512Mi"
          }
        }

        env {
          name  = "INBOX_BUCKET"
          value = google_storage_bucket.inbox.name
        }
        env {
          name  = "STATE_BUCKET"
          value = google_storage_bucket.state.name
        }
      }
    }
  }

  depends_on = [google_project_service.apis]
}

resource "google_cloud_run_v2_job_iam_member" "scheduler_runs_settle" {
  name     = google_cloud_run_v2_job.settle.name
  location = google_cloud_run_v2_job.settle.location
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.scheduler.email}"
}

resource "google_cloud_scheduler_job" "settle" {
  name             = "scoreboard-settle-every-30-minutes"
  region           = var.region
  schedule         = "*/30 * * * *"
  time_zone        = "Etc/UTC"
  attempt_deadline = "60s"

  retry_config {
    retry_count = 0
  }

  http_target {
    http_method = "POST"
    uri         = "https://run.googleapis.com/v2/projects/${var.project_id}/locations/${var.region}/jobs/${google_cloud_run_v2_job.settle.name}:run"

    oauth_token {
      service_account_email = google_service_account.scheduler.email
      scope                 = "https://www.googleapis.com/auth/cloud-platform"
    }
  }

  depends_on = [google_project_service.apis, google_cloud_run_v2_job_iam_member.scheduler_runs_settle]
}

# ---------------------------------------------------------------------------------------------------------------------
# Budget: $10 per month. This is an alert, not a hard cap.
# ---------------------------------------------------------------------------------------------------------------------

resource "google_billing_budget" "monthly" {
  billing_account = var.billing_account
  display_name    = "goodfence scoreboard USD 10"

  budget_filter {
    projects = ["projects/${data.google_project.this.number}"]
  }

  amount {
    specified_amount {
      currency_code = "USD"
      units         = "10"
    }
  }

  threshold_rules {
    threshold_percent = 0.5
  }
  threshold_rules {
    threshold_percent = 0.9
  }
  threshold_rules {
    threshold_percent = 1.0
  }

  depends_on = [google_project_service.apis]
}

# ---------------------------------------------------------------------------------------------------------------------
# Values to paste into .github/workflows/scoreboard*.yml (WIF_PROVIDER, WIF_AUDIENCE, INBOX_BUCKET).
# ---------------------------------------------------------------------------------------------------------------------

output "workload_identity_provider" {
  description = "Value for WIF_PROVIDER in the scoreboard workflows."
  value       = google_iam_workload_identity_pool_provider.github.name
}

output "workload_identity_audience" {
  description = "Value for WIF_AUDIENCE in the scoreboard workflows (the only audience the provider accepts)."
  value       = local.fixed_audience
}

output "inbox_bucket" {
  description = "Value for INBOX_BUCKET in the scoreboard workflows."
  value       = google_storage_bucket.inbox.name
}

output "state_bucket" {
  value = google_storage_bucket.state.name
}

output "attribute_condition" {
  description = "The exact entry condition, for review."
  value       = local.attribute_condition
}
