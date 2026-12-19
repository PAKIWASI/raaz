variable "do_token" {
  type      = string
  sensitive = true
}

variable "ssh_key_fingerprint" {
  type = string
}

variable "repo_url" {
  type        = string
  description = "Git URL the nodes clone to build the raaz image"
}

variable "region" {
  type    = string
  default = "fra1"
}

variable "size" {
  type    = string
  default = "s-1vcpu-1gb"
}

variable "admin_cidrs" {
  type    = list(string)
  default = ["0.0.0.0/0"]
}

variable "node_count" {
  type    = number
  default = 2
  validation {
    condition     = var.node_count >= 2
    error_message = "Run at least 2 anchor nodes (N+1 redundancy)."
  }
}
