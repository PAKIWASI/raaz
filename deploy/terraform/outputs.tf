output "anchor_ips" { value = digitalocean_droplet.anchor[*].ipv4_address }
