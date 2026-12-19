terraform {
  required_providers {
    digitalocean = { source = "digitalocean/digitalocean", version = "~> 2.0" }
  }
}
provider "digitalocean" { token = var.do_token }

resource "digitalocean_droplet" "anchor" {
  count     = var.node_count            # N+1: never fewer than 2
  name      = "raaz-anchor-${count.index + 1}"
  region    = var.region
  size      = var.size                  # s-1vcpu-1gb: $6/month, 1,000 GiB transfer
  image     = "ubuntu-24-04-x64"
  ssh_keys  = [var.ssh_key_fingerprint]
  user_data = templatefile("${path.module}/../cloud-init.yaml", { repo_url = var.repo_url })
  tags      = ["raaz-anchor"]
}

resource "digitalocean_firewall" "anchor" {
  name        = "raaz-anchor"
  droplet_ids = digitalocean_droplet.anchor[*].id
  inbound_rule {
    protocol         = "tcp"
    port_range       = "22"
    source_addresses = var.admin_cidrs
  }
  inbound_rule {
    protocol         = "tcp"
    port_range       = "7001-7100"
    source_addresses = ["0.0.0.0/0", "::/0"]
  }
  outbound_rule {
    protocol              = "tcp"
    port_range            = "1-65535"
    destination_addresses = ["0.0.0.0/0", "::/0"]
  }
  outbound_rule {
    protocol              = "udp"
    port_range            = "1-65535"
    destination_addresses = ["0.0.0.0/0", "::/0"]
  }
}
