# uFastAuthD3 Initial Setup Guide

## 📖 Table of Contents

- [Prerequisites](#prerequisites)
- [Step 1: Configure /etc/hosts for Local DNS](#step-1-configure-etchosts-for-local-dns)
- [Step 2: Generate and Install TLS/SSL Certificates](#step-2-generate-and-install-tlssl-certificates)
- [Step 3: Configure Internal URLs](#step-3-configure-internal-urls)
- [Step 4: Create Required Directories](#step-4-create-required-directories)
- [Step 5: Configure the Firewall](#step-5-configure-the-firewall)
- [Step 6: First Service Startup](#step-6-first-service-startup)
- [Step 7: Retrieve the Super-User Password](#step-7-retrieve-the-super-user-password)
- [Step 8: First Admin Login](#step-8-first-admin-login)
- [Verification](#verification)
- [Next Steps](#next-steps)

---

## Prerequisites

Ensure the following tools are installed on your system:

| Tool | Purpose | Install Command (Ubuntu/Debian) | Install Command (RHEL/CentOS) |
|------|---------|--------------------------------|-------------------------------|
| `openssl` | Crypto operations | `apt install openssl` | `dnf install openssl` |
| `systemd` | Service management | Pre-installed | Pre-installed |
| `ufw` or `firewalld` | Firewall configuration | `apt install ufw` | `dnf install firewalld` |
| `sqlite3` | Database verification | `apt install sqlite3` | `dnf install sqlite` |

For certificate generation, `easy-rsa` is recommended but optional — see [docs/CERTIFICATES.md](CERTIFICATES.md) for full details.

---

## Step 1: Configure /etc/hosts for Local DNS

If you do not have a DNS server configured for the uFastAuthD3 hostnames, use `/etc/hosts` on your machine (both the server and any client that will access the portals) to map the required hostnames to the server's IP address.

Edit `/etc/hosts` as root:

```bash
sudo editor /etc/hosts
```

Add the following lines, replacing `<server-ip>` with your server's actual IP address:

```
<server-ip>   login.localhost   admin.localhost   user.localhost
```

**Example:**

```
192.168.1.100   login.localhost   admin.localhost   user.localhost
```

---

## Step 2: Generate and Install TLS/SSL Certificates

For complete instructions on generating and installing TLS/SSL certificates, see **[docs/CERTIFICATES.md](CERTIFICATES.md)**.

---

## Step 3: Configure Internal URLs

Deployment values are centralized in `AppVars` in `/etc/ufastauthd3/ufastauthd3.conf`.
The included `web_*.conf` files reference them using `%Name%` placeholders.

```ini
AppVars {
    LoginPortalURL "https://login.localhost:8443"
    AdminPortalURL "https://iamadmin.localhost:9443"
    UserPortalURL "https://iamuser.localhost:11443"

    LoginPortalListenAddr "0.0.0.0"
    LoginPortalPort "8443"
    AdminPortalListenAddr "0.0.0.0"
    AdminPortalPort "9443"
    UserPortalListenAddr "0.0.0.0"
    UserPortalPort "11443"

    AuthHandlerListenAddr "127.0.0.1"
    AuthHandlerHost "127.0.0.1"
    AuthHandlerPort "7080"
    AppSyncListenAddr "127.0.0.1"
    AppSyncPort "7081"
}
```

This is an excerpt: retain the remaining variables from the shipped configuration.
Set the three public URLs to your deployment origins, without trailing slashes.
The shipped admin/user origins use `iamadmin.localhost` and `iamuser.localhost`;
change them to `admin.localhost` and `user.localhost` to match the DNS examples in
this guide. The login URL drives login redirects and callback/logout origin checks.

Listener addresses and ports are configured independently of public URLs so that
reverse proxies can expose different endpoints. If you change a directly exposed
portal port, update its public URL too. `AuthHandlerPort` is shared by the listener
and portal proxies; `AuthHandlerHost` is the proxy destination and must be reachable,
even if the listener binds to a wildcard address.

Also configure each service's `*TLSCertFile` and `*TLSKeyFile` values,
plus `AuthHandlerPrivateCAFile`, `WebResourcesDir`, `WebLogsDir`, and
`LoginPortalHMACSecretFile`. See [Configuration Guide](CONFIG.md#appvars-section)
for the full variable reference. Use literal values in AppVars, without nested
placeholders. Configure `UseIPv6` directly in each web service listener.
Database paths remain in the main `Auth` section.

---

## Step 4: Create Required Directories

Ensure the runtime directories exist and have the correct permissions:

```bash
# Create the database directory
sudo mkdir -p /var/lib/ufastauthd3

# Create the logs directory
sudo mkdir -p /var/log/ufastauthd3

# Set ownership (adjust user/group as needed for your deployment)
sudo chown root:root /var/lib/ufastauthd3
sudo chown root:root /var/log/ufastauthd3

# Set directory permissions
sudo chmod 0755 /var/lib/ufastauthd3
sudo chmod 0755 /var/log/ufastauthd3
```

---

## Step 5: Configure the Firewall

Open the required ports for public-facing services. Internal services (AppSync on 7081, AuthHandler on 7080) bind to localhost and do not require firewall rules.

### Required Ports

| Port | Protocol | Service | Direction | Required |
|------|----------|---------|-----------|----------|
| 8443 | TCP | Login Portal | Inbound | Yes |
| 9443 | TCP | Admin Portal | Inbound | Yes |
| 11443 | TCP | User Portal | Inbound | Yes |

### UFW (Ubuntu/Debian)

```bash
# Enable UFW if not already enabled
sudo ufw enable

# Allow Login Portal
sudo ufw allow 8443/tcp comment 'uFastAuthD3 Login Portal'

# Allow Admin Portal
sudo ufw allow 9443/tcp comment 'uFastAuthD3 Admin Portal'

# Allow User Portal
sudo ufw allow 11443/tcp comment 'uFastAuthD3 User Portal'

# Optional: Restrict Admin Portal to specific IP ranges
# sudo ufw delete allow 9443/tcp comment 'uFastAuthD3 Admin Portal'
# sudo ufw allow from 192.168.1.0/24 to any port 9443 proto tcp comment 'uFastAuthD3 Admin Portal (restricted)'

# Verify rules
sudo ufw status verbose
```

### FirewallD (RHEL/CentOS/Fedora)

```bash
# Allow required ports
sudo firewall-cmd --permanent --add-port=8443/tcp
sudo firewall-cmd --permanent --add-port=9443/tcp
sudo firewall-cmd --permanent --add-port=11443/tcp

# Apply changes
sudo firewall-cmd --reload

# Verify rules
sudo firewall-cmd --list-ports
```

---

## Step 6: First Service Startup

Enable+Start the uFastAuthD3 service:

```bash
sudo systemctl enable --now ufastauthd3.service
```

Check the service status:

```bash
sudo systemctl status ufastauthd3.service
```

Expected output should show `active (running)`.

View the startup logs:

```bash
sudo journalctl -xefu ufastauthd3 --no-pager -n 50
```

Verify all ports are listening:

```bash
ss -tlnp | grep -E '(8443|9443|11443|7080|7081)'
```

Expected output:

```
tcp  0  0  0.0.0.0:8443    0.0.0.0:*   LISTEN  .../ufastauthd3
tcp  0  0  0.0.0.0:9443    0.0.0.0:*   LISTEN  .../ufastauthd3
tcp  0  0  0.0.0.0:11443   0.0.0.0:*   LISTEN  .../ufastauthd3
tcp  0  0  127.0.0.1:7080  0.0.0.0:*   LISTEN  .../ufastauthd3
tcp  0  0  127.0.0.1:7081  0.0.0.0:*   LISTEN  .../ufastauthd3
```

---

## Step 7: Retrieve the Super-User Password

On the very first startup, uFastAuthD3 automatically generates a temporary super-user password for the `admin` account. The password is written to a temporary file, and the path is logged to the systemd journal.

### Find the Temporary Password File

```bash
sudo journalctl -xefu ufastauthd3 | grep "super-user password"
```

You will see a message similar to:

```
File '/tmp/syspwd-98ZAisMO' created with the super-user password. Login and change it immediately.
```

### Read the Temporary Password

```bash
cat /tmp/syspwd-98ZAisMO
```

**Security Warning:** This temporary file is automatically deleted after a certain period. If the file is no longer available, use the admin password reset procedure:

```bash
sudo systemctl stop ufastauthd3.service
ufastauthd3 -r
# Check logs for the new password
sudo journalctl -xefu ufastauthd3 | grep "super-user password"
```

---

## Step 8: First Admin Login

Access the Login Portal in your web browser:

```
https://login.localhost:8443
```

Since the certificates are self-signed (issued by your local CA), your browser may display a security warning, if so, install your CA certificate in the browser's trust store.

Log in with the following credentials:

| Field | Value |
|-------|-------|
| **Username** | `admin` |
| **Password** | (The temporary password retrieved in Step 7) |

During the first logging in, you will be asked to change the admin password.

And after logging in, you will be redirected to the User Portal.

---

## Verification

After completing all steps, verify your installation:

### Service Status

```bash
systemctl is-active ufastauthd3.service    # Expected: active
systemctl is-enabled ufastauthd3.service   # Expected: enabled
```

### Ports Listening

```bash
ss -tlnp | grep -E '(8443|9443|11443|7080|7081)'
```

### Database Integrity

```bash
sqlite3 /var/lib/ufastauthd3/main.db "PRAGMA integrity_check;"
# Expected: ok
```

### Web Portals Access

| Portal | URL | Expected |
|--------|-----|----------|
| Login Portal | `https://login.localhost:8443` | Login page loads |
| Admin Portal | `https://admin.localhost:9443/admin` | Redirects to login, then admin dashboard |
| User Portal | `https://user.localhost:11443/user` | Redirects to login, then user dashboard |

### Log Files

```bash
# Verify log files are being created
ls -l /var/log/ufastauthd3/
# Expected: main.db, logs.db, and .log files for each service
```

---

## Next Steps

Once uFastAuthD3 is running, refer to the following documents:

- **[docs/OPERATION.md](OPERATION.md)** — Daily operations, logging, backups, and maintenance
- **[docs/CERTIFICATES.md](CERTIFICATES.md)** — X.509 certificate generation, renewal, and maintenance
- **[docs/CONFIG.md](CONFIG.md)** — Detailed configuration reference for all web services
- **[docs/SECURITY.md](SECURITY.md)** — Security hardening guidelines
- **[docs/ARCHITECTURE.md](ARCHITECTURE.md)** — System architecture and component overview

---

## References

- [Architecture Documentation](ARCHITECTURE.md)
- [Build Instructions](BUILD.md)
- [Certificate Management](CERTIFICATES.md) — X.509 certificate generation, renewal, revocation
- [Configuration Guide](CONFIG.md)
- [Operation Guide](OPERATION.md)
- [Security Documentation](SECURITY.md)
- [Main README](../README.md)