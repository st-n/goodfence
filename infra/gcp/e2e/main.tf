# Goodfence v0.17.0 Tier B ephemeral E2E GCP Spot VM project.
#
# Strictly isolated from the CI Scoreboard project (`infra/gcp/main.tf`).
# Provisioned manually by the owner only — never applied by CI or automated tests.
# A billing budget alert is an alert, not a hard spending cap; VMs enforce
# `--provisioning-model=SPOT --instance-termination-action=DELETE --max-run-duration=20m`.

terraform {
  required_version = ">= 1.6"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

variable "e2e_project_id" {
  type        = string
  description = "Dedicated GCP project ID for ephemeral E2E Spot VMs (must be separate from Scoreboard)."
  validation {
    condition     = !can(regex("scoreboard", lower(var.e2e_project_id)))
    error_message = "e2e_project_id must be a separate project from the CI Scoreboard."
  }
}

variable "region" {
  type        = string
  description = "Default GCP region for ephemeral Spot E2E VMs."
  default     = "us-central1"
}

variable "zone" {
  type        = string
  description = "Default GCP zone supporting e2-standard-4 and t2a-standard-4."
  default     = "us-central1-a"
}

variable "billing_account" {
  type        = string
  description = "Billing account ID (XXXXXX-XXXXXX-XXXXXX) for the USD 10/month budget alert."
  validation {
    condition     = can(regex("^[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}$", var.billing_account))
    error_message = "billing_account must look like 0123AB-4567CD-89EFAB."
  }
}

variable "github_repository" {
  type        = string
  description = "GitHub repository permitted to federate via WIF for manual E2E dispatches."
  default     = "st-n/goodfence"
}

provider "google" {
  project = var.e2e_project_id
  region  = var.region
  zone    = var.zone
}

data "google_project" "this" {
  project_id = var.e2e_project_id
}

resource "google_project_service" "apis" {
  for_each = toset([
    "billingbudgets.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "compute.googleapis.com",
    "iam.googleapis.com",
    "sts.googleapis.com",
  ])
  service            = each.value
  disable_on_destroy = false
}

# ---------------------------------------------------------------------------------------------------------------------
# Minimal runner and VM runtime identities (zero access to Scoreboard buckets or jobs).
# ---------------------------------------------------------------------------------------------------------------------

resource "google_service_account" "e2e_runner" {
  account_id   = "goodfence-e2e-runner"
  display_name = "Goodfence ephemeral E2E Spot VM launcher"
  depends_on   = [google_project_service.apis]
}

resource "google_service_account" "e2e_vm" {
  account_id   = "goodfence-e2e-vm"
  display_name = "Goodfence ephemeral E2E VM runtime (no cloud permissions)"
  depends_on   = [google_project_service.apis]
}

resource "google_project_iam_member" "runner_compute_admin" {
  project = var.e2e_project_id
  role    = "roles/compute.instanceAdmin.v1"
  member  = "serviceAccount:${google_service_account.e2e_runner.email}"
}

resource "google_service_account_iam_member" "runner_uses_vm_sa" {
  service_account_id = google_service_account.e2e_vm.name
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${google_service_account.e2e_runner.email}"
}

# ---------------------------------------------------------------------------------------------------------------------
# Workload Identity Federation for manual GitHub Actions dispatch (never PRs from forks).
# ---------------------------------------------------------------------------------------------------------------------

resource "google_iam_workload_identity_pool" "github" {
  workload_identity_pool_id = "goodfence-e2e"
  display_name              = "goodfence-e2e"
  description               = "GitHub Actions identities allowed to launch 20m Spot E2E VMs."
  depends_on                = [google_project_service.apis]
}

resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  display_name                       = "GitHub Actions"

  attribute_mapping = {
    "google.subject"        = "assertion.repository"
    "attribute.repository"  = "assertion.repository"
    "attribute.event_name"  = "assertion.event_name"
    "attribute.workflow_ref" = "assertion.job_workflow_ref"
  }

  attribute_condition = join(" && ", [
    "assertion.repository == '${var.github_repository}'",
    "assertion.runner_environment == 'github-hosted'",
    "assertion.event_name == 'workflow_dispatch'",
  ])

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_service_account_iam_member" "wif_runner_binding" {
  service_account_id = google_service_account.e2e_runner.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.repository/${var.github_repository}"
}

# ---------------------------------------------------------------------------------------------------------------------
# Monthly budget alert: USD 10/month (alert only, not a hard cap).
# ---------------------------------------------------------------------------------------------------------------------

resource "google_billing_budget" "monthly" {
  billing_account = var.billing_account
  display_name    = "goodfence e2e spot USD 10"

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

output "e2e_runner_service_account" {
  description = "Service account impersonated via WIF to create/delete ephemeral Spot E2E VMs."
  value       = google_service_account.e2e_runner.email
}

output "e2e_vm_service_account" {
  description = "Unprivileged service account attached to ephemeral E2E VMs."
  value       = google_service_account.e2e_vm.email
}

output "workload_identity_provider" {
  description = "WIF provider resource name for manual E2E dispatch workflows."
  value       = google_iam_workload_identity_pool_provider.github.name
}
