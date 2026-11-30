# Where Terraform keeps its STATE: the record of what it manages on the
# switch (VLAN ids and names, port settings, and what each port held before
# Terraform took it over). It holds no password.
#
# Without a backend block, state is the file terraform.tfstate in this
# directory (never committed: .gitignore). That is fine for one person on
# one machine, if the file is backed up: lose it, and Terraform forgets what
# it manages (the switch is unchanged; `terraform import` or the adopt flags
# in vlans.tf bring it back).
#
# For a team, or for more safety, keep state in a BACKEND with locking, so
# two people cannot apply at the same time. Pick one your organisation
# already runs, for example (fill in and uncomment ONE):
#
# terraform {
#   backend "azurerm" {
#     resource_group_name  = "<resource group>"
#     storage_account_name = "<storage account>"
#     container_name       = "tfstate"
#     key                  = "fs-n8560.tfstate"
#   }
# }
#
# terraform {
#   backend "s3" {
#     bucket       = "<bucket>"
#     key          = "fs-n8560.tfstate"
#     region       = "<region>"
#     use_lockfile = true
#   }
# }
#
# terraform {
#   backend "pg" {
#     conn_str = "postgres://<host>/terraform_backend"
#   }
# }
#
# After adding or changing a backend, run `terraform init -migrate-state`.
