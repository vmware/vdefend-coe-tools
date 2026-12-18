# vDefend DFW Effective Rule Report

![PowerShell](https://img.shields.io/badge/Language-PowerShell-blue)

## Table of Contents

1. [Introduction](#introduction)
1. [Requirements](#requirements)
1. [Parameters](#parameters)
1. [Execute](#execute)
1. [Federated Mode](#federated-mode)
1. [Output](#output)
1. [Considerations](#considerations)

## Introduction

The purpose of this script is to automate the collection of effective vDefend Distributed Firewall (DFW) rules applied at the VM vNIC level, and export the data into a report.

The data in this report is pulled from the NSX REST API with GET calls only. Effective rules are determined by identifying all groups for which a VM is associated. This included nested groups, static membership and dynamic membership. Groups identified are then compared with the Applied-To / Scope configured for each individual rule. Any rules that are configured with the idenfied groups in their rule's Applied-To field, as well as any rules with a value of DFW/Any, are considered to be an effective DFW rule for the VM. This process is repeated for all VMs in the NSX inventory.

**NSX Project scoping:** If firewall rules are defined within an NSX Project (i.e., the policy/rule `parent_path` contains `/orgs/default/projects/<project_name>/`), those rules are only reported for VMs that exist within that same project. Rules under the default domain path (`/infra/domains/default`) apply to all VMs. The script discovers projects via the Policy API and builds a project-to-VM mapping so that project-scoped rules are not incorrectly applied to VMs outside that project.

## Requirements

The following prerequisites are required to successfully utilize this script:

* An NSX account with sufficient permissions to view vDefend object is required.
* PowerShell 7 or later (`pwsh`). The script uses `-SkipCertificateCheck` and `ConvertFrom-SecureString -AsPlainText`, which are not available in Windows PowerShell 5.1.

> **IMPORTANT**  
> This script is provided 'as is' without warranty of any kind. Use it at your own risk and test it in a lab before running it in production.

## Parameters

* *(Required)* **NsxManager**: The FQDN or IP of the NSX Manager (Global Manager when using `-Federated $True`).  
* *(Required)* **Username**: The NSX Username.  
* *(Optional)* **Password**: The NSX Password. User will be prompted to enter password securely if left blank.  
* *(Optional)* **Domain**: The NSX domain that will be queried. This is set to "default" if left blank. In the case of VMC-A this could be changed to cgw or mgw.  
* *(Optional)* **Federated**: Set to `$True` if the NSX Manager is a Global Manager (Federation). Set to `$False` by default. Accepts `$True` or `$False`.  
* *(Optional)* **LocalManagers**: *(Federated mode only)* An array of hashtables, each with keys `NsxManager`, `Username`, and `Password`, representing the NSX Local Managers to query for VM and VIF inventory. If omitted when `-Federated $True`, the script will interactively prompt for each Local Manager's hostname and credentials at runtime. See the [Federated Mode](#federated-mode) section for details.  
* *(Optional)* **AcceptEula**: Set to `$True` to skip the disclaimer prompt. Set to `$False` by default. Accepts `$True` or `$False`.  
* *(Optional)* **ReportFolder**: Override the default report output folder location. Default is Reports.  
* *(Optional)* **Format**: Determines output format. Accepts either "csv" or "json". JSON format provides additional detail. Default is "csv".  
* *(Optional)* **GroupReport**: Set to `$False` to skip generating the group membership report. Default is `$True`.  
* *(Optional)* **VMNames**: An array of VM names to filter the report. Only rules applied to these specific VMs will be included. Cannot be used with `GroupNames`.  
* *(Optional)* **GroupNames**: An array of Group names to filter the report. Only rules applied to VMs that are members of these specific groups will be included. Cannot be used with `VMNames`.  

## Execute

1. In a Powershell session, navigate to the vDefendObjectPrefix script folder [Change the path to the specific location on your system].

    ```Powershell
    cd C:\FolderPath\DfwEffectiveRuleReport
    ```

    * *(Example 1)*: Execute the following command to run the script and enter the NSX Manager password when prompted:

        ```Powershell
        .\EffectiveRuleReport.ps1 -NsxManager "*IP/FQDN*" -Username "*myuser*"
        ```

    * *(Example 2)*: Alternatively you can use the *Password* parameter when running the script. You can optionally define any other parameters (*Format*, *Domain*, *ReportFolder* *AcceptEula*) if you don't want to use the default values.

        ```Powershell
        .\EffectiveRuleReport.ps1 -NsxManager "*IP/FQDN*" -Username "*myuser*" -Password "*mypassword*" -Format "json" -Domain "*cgw*" -ReportFolder "Prod" -AcceptEula $true
        ```

> **NOTE**  
> JSON format provides much greater detail, which can result in large files. If the environment size is too large, the JSON export may fail due to memory constraints.  

## Federated Mode

When running against an NSX Global Manager (`-Federated $True`), the GM's search API does not index VM or VIF objects — that inventory lives exclusively on each NSX Local Manager (LM). The script therefore queries each LM directly for VM and VIF data, and also directs the effective group-association lookup for each VM to the LM that owns it.

### Auto-Discovery (default)

If `-LocalManagers` is not supplied, the script automatically discovers each LM's FQDN and username from the GM sites API (`GET /global-manager/api/v1/global-infra/sites`) via the `site_connection_info` field. Because the GM never returns passwords, the script prompts for the password of each discovered LM — one prompt per site:

```Powershell
Discovering sites and enforcement points from the Global Manager...
Found 2 site(s).
  Processing site: site-a (ID: site-a)
    Found enforcement point: default - /global-infra/sites/site-a/enforcement-points/default
    Local Manager discovered: 10.2.5.20 (user: admin)
    Enter password for Local Manager '10.2.5.20' (user: admin): ********
    Local Manager '10.2.5.20' added.
  Processing site: site-b (ID: site-b)
    Found enforcement point: default - /global-infra/sites/site-b/enforcement-points/default
    Local Manager discovered: 10.2.6.20 (user: admin)
    Enter password for Local Manager '10.2.6.20' (user: admin): ********
    Local Manager '10.2.6.20' added.
Using 2 Local Manager(s) for VM/VIF inventory.
```

If a site's `site_connection_info` is missing or contains no FQDN, the script falls back to prompting for the hostname, username, and password for that site individually.

### Pre-supplying LM Credentials via Parameter

To avoid all interactive prompts (e.g., in automated pipelines), pass the `-LocalManagers` parameter as an array of hashtables. When this parameter is provided, auto-discovery and all LM password prompts are skipped entirely:

```Powershell
$lms = @(
    @{ NsxManager = "10.2.5.20"; Username = "admin"; Password = "changeme" },
    @{ NsxManager = "10.2.6.20"; Username = "admin"; Password = "changeme" }
)

.\EffectiveRuleReport.ps1 `
    -NsxManager "nsx-gm.example.com" `
    -Username "admin" `
    -Password "changeme" `
    -Federated $true `
    -LocalManagers $lms `
    -AcceptEula $true
```

> **NOTE**  
> Policies, rules, groups, services, and context profiles are still fetched from the Global Manager. Only VM inventory, VIF inventory, and per-VM group-association lookups are directed to the Local Managers.

## Output

The following properties are included in the report:

* VM Name
* VM vNIC Name
* VM MAC Address
* VM IP Address
* ESXi Host Hostname/IP
* Policy Category
* Policy Name
* Policy Sequence
* Rule Name
* Rule Sequence
* Rule ID
* Rule Scope (Applied-To)
* Rule Source (Groups / IP Addresses)
* Rule Source Excluded (Boolean)
* Rule Destination (Groups / IP Addresses)
* Rule Destination Excluded (Boolean)
* Rule Services (In CSV format, the service display name is listed, followed by its formatted service entries such as `src_tcp80`, `dst_tcp80`, etc., separated by newlines)
* Rule Profiles
* Rule Direction
* Rule Action
* Rule Description
* Rule Logged (Boolean)
* Rule Tag
* Rule Created By
* Rule Created Date
* Rule Last Modified By
* Rule Modified Date
* Rule is Default (Boolean)
* Rule IP Protocol

## Considerations

It is important to understand that we are manipulating the data collected from the NSX Manager to derive the effective rules.  

For NSX environments using Projects, the script calls the Policy API (`/policy/api/v1/orgs/default/projects` and per-project realized-state VMs) to scope rules correctly; ensure the NSX account has read access to projects and realized state.  

It is what we know should be true based on the applied policy. This data is not natively available through the NSX API or UI.  

To determine what is being enforced at each hypervisor, you must use the ESXi command line (`summarize-dvfilter` & `vsipioctl getrules`). While this data is expected to match, if there is a communication issue between the ESXi host (network isolated) and the NSX Manager there is a possibility that a policy update made in NSX is not reflected on the ESXi host and is therefore not actually being enforced at the time the report was collected. This is an unlikely scenario and it may be a moot point if your vSphere HA host isolation response is to shut down VMs and restart on another host in the cluster.

**[Back to top](#table-of-contents)**
