# Copyright (c) 2026 Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)


class ModuleDocFragment:
    DOCUMENTATION = r"""
attributes:
  check_mode:
    support: full
requirements:
  - The C(GroupPolicy) PowerShell module on Windows. It is available through RSAT.
"""

    EXISTING = r"""
options:
  name:
    description:
      - The display name of an existing Group Policy Object (GPO).
      - Specify exactly one of O(name) and O(guid).
    type: str
  guid:
    description:
      - The unique identifier of an existing GPO.
      - Specify exactly one of O(name) and O(guid).
    type: str
"""

    FILTERS = r"""
options:
  name:
    description:
      - Filter by the display name of the Group Policy Object (GPO).
      - Mutually exclusive with O(guid).
    type: str
  guid:
    description:
      - Filter by the unique identifier of the GPO.
      - Mutually exclusive with O(name).
    type: str
"""

    SERVER = r"""
notes:
  - The module uses the credentials of the account that runs it.
  - If the Windows host must authenticate to a remote domain controller, use Kerberos delegation, CredSSP, or C(become).
options:
  domain_server:
    description:
      - The fully qualified name of the domain controller. Windows selects the controller by default.
      - You can set this option in C(module_defaults) for C(group/microsoft.ad.group_policy).
    type: str
"""
