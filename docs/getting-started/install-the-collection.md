# Install the collection

You install the collection from a pinned git commit so a run today and a run in a year use the same code.

## 1. Create a working directory

Run the rest of this guide as root, from a directory only root can read. In local mode this directory holds your pinned `requirements.yml`, your host variables and your secret files.

```bash
sudo -i
```

In the root shell:

```bash
install -d -m 0700 /opt/secure-vps
cd /opt/secure-vps
```

## 2. Pin the version

Create `requirements.yml` from [`examples/requirements.yml`](https://github.com/LuunaVR/Ansible-Secure-VPS/blob/main/examples/requirements.yml):

```yaml
collections:
  - name: https://github.com/LuunaVR/Ansible-Secure-VPS.git
    type: git
    version: "0000000000000000000000000000000000000000"   # replace with the commit id of a release tag; keep the quotes
```

Use the full commit id of the release you want, not the tag name. A commit id cannot be moved, a tag can. Keep the tag name in a comment so you know what you are on. Keep the quotes around the id: without them YAML reads an id made only of digits as a number.

To find the commit id of a tag:

```bash
git ls-remote --tags https://github.com/LuunaVR/Ansible-Secure-VPS.git
```

If the tag is annotated, two lines are listed for it; use the id on the line that ends in `^{}`, which is the commit.

## 3. Install

```bash
ansible-galaxy collection install -r requirements.yml -p collections
```

The collection lands in `collections/ansible_collections/luunavr/secure_vps`.

## 4. Tell Ansible where to find it

Because the playbooks are run by their fully qualified name, Ansible has to be told about the local `collections` directory. Set it for the shell you work in:

```bash
export ANSIBLE_COLLECTIONS_PATH="$PWD/collections"
```

Alternatively put `collections_path = ./collections` under `[defaults]` in an `ansible.cfg` next to your variables file.

Check that it is found:

```bash
ansible-galaxy collection list luunavr.secure_vps
```

The four playbooks are now available as `luunavr.secure_vps.tunnel`, `luunavr.secure_vps.baseline`, `luunavr.secure_vps.monitoring` and `luunavr.secure_vps.verify`.

!!! note
    Do the `export` again in every new shell, or use the `ansible.cfg` file, otherwise Ansible reports that the playbook cannot be found.

Next: [Configure](configure.md).
