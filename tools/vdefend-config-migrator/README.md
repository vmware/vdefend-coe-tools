# vDefend Configuration Migrator

![PowerShell](https://img.shields.io/badge/Language-PowerShell-blue)
![Version](https://img.shields.io/badge/Migrator-v2.2.0-green)

```mermaid
flowchart LR;
    A["1: Run Discovery"]==>S{{"Starting State"}}
    Z---->S
    S==>EX["4: Export Effective IPs"];
    EX==>AD["5: Add Effective IPs<br/>(Static, Source & Destination)"];
    AD==>B["7: Copy Groups"];
    B-.->Z["19-23: Delete/Revert"];
    B==>C["8: Copy Services"];
    C==>D["9: Copy Profile Attributes"];
    C-.->Z;
    D==>E["10: Copy Context Profiles"];
    D-.->Z;
    E==>F["11: Copy Policies & Rules"];
    E-.->Z;
    F==>G[\"Migrate Workloads"\]
    F-.->Z;
    G==>H["13: Apply VM Tags"];
    G==>I["14: Apply Static Members"];
    G==>J["17: Apply Segment Port Tags"];
    H-.->G;
    I-.->G;
    J-.->G;
    G==>CL["15: Cleanup Effective IPs"];
    CL==>CT["18: Cleanup Migration Tags"];
```

## Table of Contents

1. [Introduction](#introduction)
1. [Requirements](#requirements)
1. [NSX Discovery [Step 1]](#nsx-discovery-step-1)
    1. [Execute [Discovery]](#execute-discovery)
    1. [Output [Discovery]](#output-discovery)
1. [NSX Migrator [Step 2]](#nsx-migrator-step-2)
    1. [Parameters [Migrator]](#parameters-migrator)
    1. [Execute [Migrator]](#execute-migrator)
    1. [Output [Migrator]](#output-migrator)
1. [Selective Security Policy Migration](#selective-security-policy-migration)
1. [Sync Modes](#sync-modes)
1. [Destination Modes](#destination-modes)

## Introduction

The purpose of this script is to automate the migration of vDefend objects from one NSX instance to another. It is also possible to bulk delete these objects from the destination NSX Manager to revert if needed. The script includes an **effective IP remediation** workflow to preserve the dynamic (VM-derived) IP membership of Security Groups across the migration boundary. The objects that can be migrated include:

* VM Tags
* Security Groups (Including static group members)
* Services
* Profile Attributes (FQDNs, Custom URLs)
* Context Profiles
* DFW Security Profiles and associated Rules

The script also includes configuration discovery, which will export reports of the following:

* VM Tag mapping (Tag and Scope used for each VM)
* Services
* Service Entries (Ports, Protocols, Resource Types, ALG, etc)
* Security Groups
* Security Group Expressions (Dynamic Membership Criteria, Static IPs, Static MAC Addresses, etc)
* Security Group Membership Mapping (VM based membership)
* Context Profiles
* Context Profile Attributes (FQDNs, Custom URLs)
* DFW Policies
* DFW Rules
* VMs with Tags (following tag design)
* VMs without Tags or Tags without Scope

## Requirements

The following prerequisites are required to successfully utilize this script:

* The destination NSX manager must be deployed first. Administrative credentials to the source and destination NSX managers is required.

* PowerShell 7.2 or later is required (the script enforces this with `#Requires -Version 7.2`).

* The Powershell Module ImportExcel is required if you intend to export a Duplicates Report before a migration.

* In order to make use of the revert function (delete copied objects from destination), you must create a dedicated user account for the Destination NSX Manager that is only used with this script. Think of this as a Service Account. This is because the revert / delete function of the script operates by pulling all applicable objects created by this specific user account in order to know what needs to be deleted. This is useful because any object created by other accounts will never be deleted, which serves as a safety mechanism.

> [!CAUTION]]  
> This script is provided 'as is' without warranty of any kind. Use it at your own risk and test it in a lab before running it in production.

**[Back to top](#table-of-contents)**

## NSX Discovery [Step 1]

Before any migrations, you must first run the Discovery phase.

**Note: The Discovery phase is now built directly into the Migrator script.** You should use the built-in discovery option on the Migrator script.

This process will export the vDefend configurations in CSV format into a `Reports` folder that can be used as a reference throughout migration activities. Some of these files, such as the VMs report, will be used when running the migrator to determine Tag-to-VM mapping as workloads are eventually migrated.

### Execute [Discovery]

1. In a Powershell session, navigate to the NsxConfigMigrator script folder [Change the path to the specific location on your system].

    ```Powershell
    cd C:\FolderPath\vDefendConfigMigrator
    ```

2. The Discovery phase exports a Duplicates Report in Excel format, which requires the `ImportExcel` PowerShell module. Install it using the following command if you haven't already:

    ```Powershell
    Install-Module ImportExcel
    ```

3. Execute the `vDefendMigrator.ps1` script (refer to the [Parameters [Migrator]](#parameters-migrator) section for available arguments).

    ```Powershell
    .\vDefendMigrator.ps1 -SourceNsxManager "*IP/FQDN*" -SourceUsername "*myuser*" -DestinationNsxManager "*IP/FQDN*" -DestinationUsername "*myuser*"
    ```

4. When the interactive menu appears, select option **1: Run Discovery** from the Pre-Migration section.

### Output [Discovery]

The following files will be exported into the .\Reports\ folder. Each file will have a date timestamp appended in the filename with the format *YYYYMMDD_HHMMSS*.

* **Attributes.csv**: Context profile attributes (FQDNs, Custom URLs)  
* **ContextProfiles.csv**: L7 context profiles  
* **DuplicatesReport.xlsx**: An Excel file that compares the source and destination managers to find duplicated resources (Groups, Services, Context Profiles, Security Policies) that may conflict.  
* **EffectiveIPs.csv**: Dynamic Security Group VM-derived IP addresses which are needed for the remediation workflow.  
* **Expressions.csv**: Security group membership criteria  
* **Groups.csv**: Security groups  
* **Rules.csv**: DFW rules  
* **SecurityPolicies.csv**: DFW security policies  
* **SegmentPort-Tags.csv**: Segment Ports and their associated NSX Tags (only written if tagged Segment Ports with an attached VM interface exist). See [Tag Reports](#tag-reports).  
* **ServiceEntries.csv**: Service entries (Ports, Protocols, Resource Types, ALG, etc)  
* **Services.csv**: Services  
* **VM-Tags.csv**: VMs and their associated NSX Tags. This file should be referenced when running the Apply VM Tags option.  

**[Back to top](#table-of-contents)**

## NSX Migrator [Step 2]

After completing the Discovery phase via Option 1, you can proceed with migrating the NSX vDefend configuration using the same `vDefendMigrator.ps1` script.

This script will GET the current objects in the source NSX Manager and execute POST/PATCH API calls to create those objects at the destination NSX Manager. Objects that do not already exist at the destination are created. Objects that already exist are checked for drift and, depending on the *SyncMode* parameter, are either reported (default) or updated automatically (see [Sync Modes](#sync-modes)). Therefore you can cancel the script at anytime and re-run to resume where you left off.

### Parameters [Migrator]

* *(Required)* **SourceNsxManager**: The FQDN or IP of the Source NSX Manager.  
* *(Required)* **SourceUsername**: The Source NSX Username.  
* *(Optional)* **SourcePassword**: The Source NSX Password. User will be prompted to enter password securely if left blank.  
* *(Optional)* **SourceDomain**: The Source NSX domain that will be queried. This is set to "default" if left blank. In the case of VMC-A this could be changed to cgw or mgw.  
* *(Optional)* **SourceGlobal**: Set to $True if the Source NSX Manager is a Global Manager (Federation). Set to $False by default. Accepts $True or $False.  
* *(Required)* **DestinationNsxManager**: The FQDN or IP of the Destination NSX Manager.  
* *(Required)* **DestinationUsername**: The Destination NSX Username.  
* *(Optional)* **DestinationPassword**: The Destination NSX Password. User will be prompted to enter password securely if left blank.  
* *(Optional)* **DestinationDomain**: The Destination NSX domain that will be queried. This is set to "default" if left blank. In the case of VMC-A this could be changed to cgw or mgw.  
* *(Optional)* **DestinationGlobal**: Set to $True if the Destination NSX Manager is a Global Manager (Federation). Set to $False by default. Accepts $True or $False. Cannot be combined with `DestinationOrg`/`DestinationProject`.  
* *(Optional)* **DestinationOrg**: The NSX-T Org ID to migrate objects into. Required when targeting a Project or VPC destination. See [Destination Modes](#destination-modes) below.  
* *(Optional)* **DestinationProject**: The NSX-T Project ID within the specified Org to migrate objects into. Requires `DestinationOrg`. See [Destination Modes](#destination-modes) below.  
* *(Optional)* **DestinationVpc**: The VPC ID within the specified Org/Project to migrate Groups and Security Policies into. Requires `DestinationOrg` and `DestinationProject`. When set, the script operates in **vpc** destination mode. See [Destination Modes](#destination-modes) below.  
* *(Optional)* **Prefix**:  This can be used to prefix all copied object names and IDs (includes Groups, Services, Context Profiles and Policies).  
* *(Optional)* **DisableRules**:  Set this value to $False if you wish for rules to be imported as activated. Set to $True by default. Accepts $True or $False.  
* *(Optional)* **DeleteUser**: This should be the user account that was used to create objects at the destination NSX Manager. When using the delete option(s), only objects created by this account will be deleted. If left blank, this will be set to the DestinationUsername by default. Note that the delete operation also honors the **Prefix** parameter; if a prefix is specified, only objects with that prefix (and created by the DeleteUser) will be deleted.  
* *(Optional)* **GrpMemberOutput**: The csv filename that tracks Security Group static members as the groups are migrated. This is also referenced when using the Apply Static Group Members. Set to GroupMembers.csv by default.  
* *(Optional)* **EffectiveIpOutput**: The csv filename used by the effective IP remediation workflow (options 4, 5, and 15). Acts as both the human-readable sheet and the manifest consumed by Add and Cleanup. Set to EffectiveIPs.csv by default.  
* *(Optional)* **LogFileOutput**: The log filename for the migrator. If left blank, this will bet set to migrator.log by default.  
* *(Optional)* **VMTagInput**: The csv filename input that contains the VM to Tag mapping. This is the VM file output by the Discovery phase. If left blank, the script will prompt for the file location when using the Apply VM Tag option.
* *(Optional)* **SegmentPortTagsFile**: The csv filename input that contains the Segment Port to Tag mapping. This is the Segment Port Tag file output by the script. If left blank, the script will prompt for the file location when using the Apply Segment Port Tags option.
* *(Optional)* **StopOnError**: This option will determine if the script waits for user-input to continue if an error is received during an API call. Set to $True by default. Accepts $True or $False.  
* *(Optional)* **SyncMode**: Controls what happens when an object already exists at the destination and has changed at the source since it was last migrated. `ReportOnly` (default) reports the drift without changing the destination. `AutoUpdate` automatically pushes source changes to the destination. See [Sync Modes](#sync-modes).  
* *(Optional)* **DriftReportOutput**: The csv filename for the drift report listing existing destination objects that are out of sync. Set to Reports\DriftReport_&lt;timestamp&gt;.csv by default. See [Sync Modes](#sync-modes).  
* *(Optional)* **HtmlReportOutput**: The filename for the HTML migration report that is written after each migration action (options 7-12, 16 and 18) and each delete action (options 19-23). Set to Reports\MigrationReport_&lt;timestamp&gt;.html by default. See [Migration Report](#migration-report).  
* *(Optional)* **SecurityPolicyNames**: One or more Security Policy display names or IDs to migrate with Option 11 (Select). When set, Option 11 skips the A/S prompt and the interactive picker, and goes straight to the dependency preview. Example: `-SecurityPolicyNames "App1-Policy","App2-Policy"`. See [Selective Security Policy Migration](#selective-security-policy-migration).  
* *(Optional)* **SecurityPolicyFile**: A text file with one Security Policy display name or ID per line (blank lines and lines starting with `#` are ignored). Behaves like *SecurityPolicyNames*; both can be combined.  
* *(Optional)* **PolicyDependencyOutput**: The csv filename for the dependency list produced by a selective Security Policy migration. Set to Reports\PolicyDependencies_&lt;timestamp&gt;.csv by default.  
* *(Optional)* **VerboseOutput**: This switch will enable verbose output for all POST and PATCH API calls, including the JSON body.

### Execute [Migrator]

1. In a Powershell session, navigate to the NsxConfigMigrator folder [Change the path to the specific location on your system].

    ```Powershell
    cd C:\MyPath\NsxConfigMigrator
    ```

2. *(Example 1)*: Execute the following command to run the NSX Migrator script and enter the NSX Manager passwords when prompted.

    ```Powershell
    .\vDefendMigrator.ps1 -SourceNsxManager "*IP/FQDN*" -SourceUsername "*myuser*" -DestinationNsxManager "*IP/FQDN*" -DestinationUsername "*myuser*"
    ```

* *(Example 2)*: If the destination NSX Manager is a brownfield environment, consider using *Prefix* to add a prefix string to all objects.

    ```Powershell
    .\vDefendMigrator.ps1 -SourceNsxManager "*IP/FQDN*" -SourceUsername "*myuser*" -DestinationNsxManager "*IP/FQDN*" -DestinationUsername "*myuser*" -Prefix "Migrated_"
    ```

    > **NOTE**  
    > Without *Prefix* specified, if an object is found at the destination with the same ID then the object is not copied.
    >
    > With *Prefix* specified, all objects are copied even if an object with the same ID, excluding prefix, already exits in the destination. If an object with the same ID, including prefix, exists in the destination then the object is not copied. The script will also add a number of Tags to copied objects to indicate the NSX Source, Prefix and if there are any Duplicate objects found with the same Display Name or ID (excluding prefix).

* *(Example 3)*: In this case we are configuring a custom domain for the source / destination because these NSX Managers exist in VMC-A. We are also defining a *DeleteUser* that's different than our *DestinationUsername*, which may be needed if the user that copied objects initially is different than the user that will be deleting (reverting) those objects (this should be an uncommon scenario). We are also defining a different file location of *GrpMemberOutput*, *LogFileOutput* and *VMTagInput*. Finally we are setting *StopOnError* to $false because we want the script to continue past API call errors to minimize human interaction.

    ```Powershell
    .\vDefendMigrator.ps1 -SourceNsxManager "*IP/FQDN*" -SourceUsername "*myuser*" -SourcePassword "*mypassword*" -SourceDomain "*cgw*" -DestinationNsxManager "*IP/FQDN*" -DestinationUsername "*myuser*" -DestinationPassword "*mypassword*" -DestinationDomain "*cgw*" -DeleteUser "*myotheruser*" -GrpMemberOutput "*C:\MyPath\Reports\GroupMembers.csv*" -LogFileOutput "*C:\MyPath\migrator.log*" -VMTagInput "*C:\MyPath\Reports\VM-Tags_YYYYMMDD_HHMMSS.csv*" -StopOnError $false
    ```

1. Select an option from the provided list:

    ```Console
    --- Pre-Migration ---
    "1:  Run Discovery"
    "2:  Export Duplicates Report"
    "3:  Export Static Group Members"
    "4:  Export Effective IPs"
    "5:  Add Effective IPs (Static, Source & Destination)"
    "6:  Export Tag Report"

    --- Migration ---
    "7:  Copy Groups"
    "8:  Copy Services"
    "9:  Copy Profile Attributes"
    "10: Copy Context Profiles"
    "11: Copy Security Policies and Rules (All or Selected)"
    "12: Copy All"

    --- Post-Migration ---
    "13: Apply VM Tags"
    "14: Apply Static Group Members"
    "15: Cleanup Effective IPs"
    "16: Enable Migrated Rules"
    "17: Apply Segment Port Tags"
    "18: Cleanup Migration Tags"

    --- Rollback ---
    "19: Delete Copied Groups"
    "20: Delete Copied Services"
    "21: Delete Copied Context Profiles"
    "22: Delete Copied Security Policies and Rules"
    "23: Delete All Copied"

    --- Other ---
    "24: Build NSX Domain Map"
    "25: Set Destination Scope"
    
    "Q:  Quit"
    ```

> **NOTE**  
> Selecting Option 11 asks whether to copy **(A)ll** Security Policies (the original behavior) or **(S)elect** specific policies. In Select mode, every Group, Service, Context Profile and Custom Attribute the chosen policies need, including nested child groups and services, is migrated automatically first. See [Selective Security Policy Migration](#selective-security-policy-migration).
>
> Selecting Option 12 will copy all Groups, Services, Profile Attributes, Context Profiles, Security Policies and Rules in that order.
>
> Similarly Option 23 will delete all Rules, Security Policies, Context Profiles, Services and Groups in that order.
>
> You may need to run the delete operation more than once to delete remaining objects that may have had dependencies, such as nested groups.  
> If multiple NSX Domains exist in the source NSX Manager, use option 24 to build the Source -> Destination domain mapping.  
> Selecting Option 2 will Export a multi-tab Excel file with any duplicate objects discovered (ImportExcel module required). This can be run before executing a migration and is particularly useful if migrating into a brownfield NSX environment.
>
> Selecting Option 3 scans the source Security Groups for static members (VMs, vNICs, Segment Ports, etc.) and appends them to the *GroupMembers.csv* file (*-GrpMemberOutput*) without copying any groups. Members already listed in the file are not added again. This file is later consumed by Option 14 (Apply Static Group Members). See [Group Members](#group-members)
>
> Selecting Option 6 exports the VM Tag Report (*VM-Tags_&lt;timestamp&gt;.csv*) and the Segment Port Tag Report (*SegmentPort-Tags_&lt;timestamp&gt;.csv*) from the source NSX Manager into the `Reports` folder. The VM report is the input for Option 13 (Apply VM Tags) and the Segment Port report is the input for Option 17 (Apply Segment Port Tags). The Segment Port report is only written if tagged Segment Ports with an attached VM interface are found. See [Tag Reports](#tag-reports).
>
> Selecting Option 16 enables all rules in the Security Policies that were copied to the destination (rules are migrated disabled by default via the `DisableRules` parameter). It lists the disabled rules and requires typing `ENABLE` to proceed.
>
> Selecting Option 18 removes the tags the Migrator added to destination objects: `Migrator-LastSync` on every migrated object, plus `Mig-Source`, `Mig-Prefix` and the `Mig-Group` / `Mig-Service` / `Mig-Profile` duplicate markers added when a **Prefix** is used. It scans the Groups, Services, Context Profiles and Security Policies in the current destination scope, lists every object that carries one of these tags, and requires typing `CLEANUP` to proceed. Each object is re-read and PATCHed back with its read-only fields (`_revision`, `_create_time`, `path`, `unique_id`, etc.) removed and only its tag list changed. All other tags and configuration are kept, and Security Policy rules are not touched. Run this only after the migration is complete: once the tags are gone, [drift detection](#sync-modes) no longer recognizes the objects as migrated.
>
> Selecting Option 25 opens the interactive destination scope selector. The current scope is shown next to the option label (e.g. `[default]`, `[org1/proj1]`, or `[org1/proj1/vpc1]`). The selector prompts for Org → Project → VPC in sequence; leaving the VPC prompt blank selects Project scope. This is equivalent to providing `DestinationOrg`, `DestinationProject`, and `DestinationVpc` as script parameters, but allows changing the scope at any point during an interactive session.
>
> **Effective IP Remediation (Options 4 / 5 / 15)** — When dynamic Security Groups are migrated, VM-derived (effective) IPs are lost as workloads move to the destination. Use options 4, 5, and 15 in this order to remediate:  
>
> 1. **4 – Export Effective IPs**: Queries each source group's effective IP members and subtracts any IPs already covered by a static `IPAddressExpression` member (single IP, CIDR, or range). Writes the net-new IPs to `EffectiveIPs.csv` (both a human-readable sheet and the cleanup manifest).  
> 2. **5 – Add Effective IPs**: Reads the manifest and statically pins those IPs onto both the source and destination groups as `IPAddressExpression` members. Merges into an existing expression when one is present; otherwise creates a new one (with an `OR` conjunction if other expressions exist).  
> 3. **Option 7 – Copy Groups**: Run the normal Copy Groups step. Because the effective IPs are now static members on the source, they are carried to the destination automatically.  
> 4. *(Migrate workloads and apply tags as normal.)*  
> 5. **15 – Cleanup Effective IPs**: Reads the same manifest and removes exactly those IPs from the source, destination, or both groups based on user selection. Pre-existing static members are never removed. An `IPAddressExpression` that becomes empty after removal is dropped entirely (along with its adjacent `ConjunctionOperator`).

## Selective Security Policy Migration

Use this to migrate one application (or a handful of policies) at a time instead of the whole DFW configuration. Select **Option 11** and answer **S** at the prompt:

```Console
Copy (A)ll Security Policies, or (S)elect specific policies (their dependencies are migrated automatically)? [A/S] (default A)
```

### Choosing the policies

The script lists every user-created Security Policy in the mapped source domain(s), with its domain, category, sequence, rule count, applied-to scope and whether it already exists at the destination.

* **Grid (Windows desktop sessions)**: A filterable `Out-GridView` window opens. Use the filter box, select one or more rows (Ctrl/Shift-click) and click **OK**. **Cancel** returns to the menu.
* **Console (fallback, or when no GUI is available)**: A numbered list is shown. Enter:
  * `1,3,7-12` to select by number or range
  * `all` to select every policy currently listed
  * `/text` to filter the list (by name, category, domain or ID), or `/` to clear the filter
  * `c` to cancel
* **Non-interactive**: Supply `-SecurityPolicyNames` and/or `-SecurityPolicyFile`. Entries are matched case-insensitively against the display name or ID. Entries that don't match are reported and ignored. A name that exists in more than one domain selects all matches.

    ```Powershell
    .\vDefendMigrator.ps1 -SourceNsxManager "*IP/FQDN*" -SourceUsername "*myuser*" -DestinationNsxManager "*IP/FQDN*" -DestinationUsername "*myuser*" -SecurityPolicyFile ".\App1-Policies.txt"
    ```

    ```Text
    # App1-Policies.txt
    App1-Web-Policy
    App1-DB-Policy
    ```

### How dependencies are resolved

The script reads the policy's Applied To scope and every rule's sources, destinations, Applied To, services and context profiles, then follows them recursively:

| Object | What is followed | Notes |
| ------ | ---------------- | ----- |
| **Groups** | `PathExpression` group members (nested groups), any depth | Child groups are always created before their parents. Groups in a source domain that is not in the Domain Map are reported (use Option 24). |
| **Services** | `NestedServiceServiceEntry` references, any depth | Child services are created first. Referenced system services are shared or copied exactly as Option 8 does, but only the ones the policies use. |
| **Context Profiles** | Custom (non-system) profiles used by the rules | System profiles are referenced, not copied. |
| **Custom Attributes** | The `CUSTOM_URL` / `DOMAIN_NAME` values used by those profiles | Only the referenced values are added, not every custom attribute. |

Things that are **not** migrated, and are reported instead:

* System-created groups, services and profiles (a warning is raised if one is missing at the destination).
* Segments, segment ports and other infrastructure objects that a group references as a static path member.
* References that no longer exist at the source.

`ANY` and raw IP addresses in rules are ignored, since they need no dependency.

### Preview and confirmation

Before anything is changed, the script prints each selected policy with its dependency tree. Every object is tagged **[new]**, **[exists - sync checked]** or **[system - referenced]**. Totals, unresolved references and missing system objects are listed too. The same list is written to *PolicyDependencies_&lt;timestamp&gt;.csv* (*-PolicyDependencyOutput*). Nothing is migrated until you answer **Y**; this applies even when the policies were supplied through parameters.

### Migration order and sync behavior

The objects are migrated in this order: Groups → Services → Custom Attributes → Context Profiles → Security Policies and Rules. Each step reuses the matching Copy option (7–11), restricted to the required objects. That means **Prefix**, duplicate tagging, Project/VPC handling and the Resource Share all behave exactly as they do for a full copy. Objects that already exist at the destination go through the normal drift check and follow the current **SyncMode** (see [Sync Modes](#sync-modes)). A dependency that is in drift still exists at the destination, so it doesn't block its policy.

If a required dependency **fails** or is **skipped** (for example, an unsupported member type in a VPC), every policy that needs it is marked **Skipped** and is not sent to NSX. The reason appears on the report's *Issues* tab. Fix the dependency and run Option 11 → Select again.

Selected policies are appended at the destination in their original relative order. Rules follow the `DisableRules` parameter, as usual.

### Reporting and logging

* The HTML [Migration Report](#migration-report) adds a **Policy Selection** tab with one section per selective run. Each section lists the selected policies and their outcome, every dependency (with its parent / nesting, depth, the policies that required it, whether it existed before the run, and its outcome), and the unresolved / system references.
* The *Results* tab gains a **Required By** column showing which selected policy pulled each object in.
* The log file records the selection method, every resolved dependency chain (e.g. `Group 'web' <- Group 'app-all' <- policy 'App1'`), the preview answer, each phase and the final summary. These entries are tagged `[PolicySelect]`.
* Rollback options 19–23 work from the Migrator's ownership/prefix tags, so they also remove objects created by a selective migration.

**[Back to top](#table-of-contents)**

## Sync Modes

By default the Migrator only creates objects that do not exist at the destination. The **-SyncMode** parameter controls what happens to objects that *already* exist at the destination (Groups, Services, Context Profiles and Security Policies). It accepts `ReportOnly` (default) or `AutoUpdate`.

### How drift is detected

Each object the Migrator creates or updates is stamped with a `Migrator-LastSync` tag containing the time of the sync. On every later Copy run, each existing destination object is compared against the source and classified as one of:

| Status | Meaning | Detection |
| -------- | --------- | ----------- |
| **Up To Date** | No action needed. | Source has not been modified since the `Migrator-LastSync` time. |
| **Drift - Source Modified** | Changed at the source after the last sync. | Source `_last_modified_time` is newer than the `Migrator-LastSync` tag, **or** the destination object has no tag (it was not created by the Migrator). |
| **Drift - Destination Modified** | Edited manually at the destination after migration. | The destination object's last modified user is not the `DestinationUsername`. |

### ReportOnly (default)

* Objects with **Source Modified** drift are listed but **not** changed. The console shows *"Manual Update Required"*.
* Findings are written to the drift CSV (*-DriftReportOutput*) and the **Sync & Drift** tab of the [Migration Report](#migration-report).
* Safe to run at any time to preview what an update would change.

### AutoUpdate

* Objects with **Source Modified** drift are re-pushed (PATCH) to the destination with the current source definition, and the `Migrator-LastSync` tag is refreshed. The console shows *"Drift detected ... Syncing changes..."*.
* Objects that are **Up To Date** are skipped.
* Objects with **Destination Modified** drift are **never overwritten**, in either mode. They are reported for manual reconciliation so that manual changes at the destination are not lost.
* Existing destination objects that have no `Migrator-LastSync` tag (not created by the Migrator) are treated as source-modified and will be updated and tagged in `AutoUpdate` mode. Review the `ReportOnly` output first if the destination is a brownfield environment.
* Option 18 (Cleanup Migration Tags) removes the `Migrator-LastSync` tags. After cleanup, every previously migrated object is treated as not created by the Migrator.

Object-specific behavior in `AutoUpdate` mode:

* **Groups**: Static members already present at the destination are preserved. Static IP addresses (`IPAddressExpression`) and static VM / external ID members (`ExternalIDExpression`) from the source and destination are **merged** (de-duplicated) rather than replaced, so IPs added by the Effective IP remediation workflow and VMs added by *Apply Static Group Members* are not lost. Other membership criteria are replaced with the source definition.
* **Services**: Service entries that were removed from the source Service are also removed from the destination Service.
* **Context Profiles and Security Policies**: Updated to match the source (Security Policies are re-pushed with their Rules).

### Recommended workflow

1. Run the Copy option(s) with the default `ReportOnly` mode and review the drift report / **Sync & Drift** tab.
2. Reconcile any **Destination Modified** objects manually.
3. Re-run the Copy option(s) with `-SyncMode AutoUpdate` to push the source changes.

    ```Powershell
    .\vDefendMigrator.ps1 -SourceNsxManager "*IP/FQDN*" -SourceUsername "*myuser*" -DestinationNsxManager "*IP/FQDN*" -DestinationUsername "*myuser*" -SyncMode AutoUpdate
    ```

> **NOTE**
>
> When a *Prefix* is used, only the prefixed object at the destination is considered the Migrator's copy and eligible for sync. Drift is only evaluated for the objects processed by the Copy option you select (Groups, Services, Context Profiles, Security Policies, or Copy All).

**[Back to top](#table-of-contents)**

## Destination Modes

The migrator supports three destination scopes, which control where objects are written in the destination NSX Manager:

| Mode | Parameters | Object | URI |
| ---- | ---------- | ------ | --- |
| **Default** | *(none)* | Groups & Policies | `infra/domains/{domain}/...` |
| | | Services, Profiles, Attributes | `infra/...` |
| **Project** | `DestinationOrg` + `DestinationProject` | Groups & Policies | `orgs/{org}/projects/{proj}/infra/domains/{domain}/...` |
| | | Services, Profiles, Attributes | `orgs/{org}/projects/{proj}/infra/...` |
| **VPC** | `DestinationOrg` + `DestinationProject` + `DestinationVpc` | Groups | `orgs/{org}/projects/{proj}/vpcs/{vpc}/groups/...`¹ |
| | | Policies | `orgs/{org}/projects/{proj}/vpcs/{vpc}/security-policies/...` |
| | | Services, Profiles, Attributes | `orgs/{org}/projects/{proj}/infra/...` |

¹ In VPC mode, Security Groups are always written to the VPC itself. They are not added to the Resource Share.

### Notes

* `DestinationGlobal` cannot be combined with `DestinationOrg`, `DestinationProject`, or `DestinationVpc`.
* In **vpc** mode, Services and Context Profiles always land at the Project level (`infra/services/...`, `infra/context-profiles/...`) and are automatically shared with every VPC in the project via a Resource Share named `vDefend_Migrator_Share`. See [Resource Share](#resource-share) below.
* In **vpc** mode, group membership that references a Segment is converted to a VPC subnet: `Segment` member types in conditions and external ID expressions become `VpcSubnet`, and segment paths are remapped to `/orgs/{org}/projects/{proj}/vpcs/{vpc}/subnets/{segment-id}` using the same ID. Each conversion is logged and listed on the **Warnings** tab of the migration report. The VPC subnet with the matching ID must already exist in the VPC. Groups that use any other member type not supported by VPC Security Groups (anything other than `VpcSubnet`, `VpcSubnetPort` and `VirtualMachine`) are not copied and appear as **Skipped** on the **Issues** tab.

### Resource Share

In VPC mode the migrator automatically maintains a single Resource Share named `vDefend_Migrator_Share` at the Project infra path (`orgs/{org}/projects/{proj}/infra/shares/vDefend_Migrator_Share`). The share is created (or refreshed) whenever Services or Context Profiles are added to it and is configured with:

* `sharing_strategy: ALL_DESCENDANTS`
* `sharedWith`: all VPC paths enumerated at the time of the copy operation

The `resources` child object (`…/resources/vDefend_Migrator_Share`) is kept deduplicated; re-running a copy operation is safe and will not produce duplicate entries.

> **Note** — The Resource Share blocks deletion of the Services and Context Profiles it contains (NSX error 500030), and it cannot be removed while rules in VPC Security Policies still reference those objects. When you choose **Delete Copied Services / Context Profiles** or **Delete All Copied** in VPC mode, the Migrator therefore deletes the copied Security Policies first. If the share exists it then asks whether to delete `vDefend_Migrator_Share` (its `resources` child is removed first) before deleting the remaining objects. If you answer **N**, or the share is still referenced by Security Policies the Migrator did not create, the Services and Context Profiles are skipped and the policies that block the share are listed. Groups are never affected by the share and are always deleted. **Delete Copied Groups** and **Delete Copied Security Policies and Rules** never need the share removed. The share is recreated automatically by the next copy operation.

### Examples

Project mode:

```Powershell
.\vDefendMigrator.ps1 -SourceNsxManager "10.0.0.1" -SourceUsername "admin" -DestinationNsxManager "10.0.0.2" -DestinationUsername "admin" -DestinationOrg "default" -DestinationProject "my-project"
```

VPC mode (supply VPC ID on the command line):

```Powershell
.\vDefendMigrator.ps1 -SourceNsxManager "10.0.0.1" -SourceUsername "admin" -DestinationNsxManager "10.0.0.2" -DestinationUsername "admin" -DestinationOrg "default" -DestinationProject "my-project" -DestinationVpc "my-vpc"
```

VPC mode (select interactively via menu option 25 — Set Destination Scope):

```Powershell
The scope selector will list Orgs → Projects → VPCs in sequence. Leave the VPC prompt blank to revert to Project scope.
```

## Output [Migrator]

### Group Members

The *GroupMembers.csv* file can be generated ahead of time with option **3 (Export Static Group Members)**, or it is populated automatically when the ***Copy Groups*** option runs. Each row contains the member type, display name, ID, group name, group ID and domain.

When the ***Copy Groups*** option is executed against Security Groups with static VM members a *GroupMembers.csv* is exported that contains each individual VM member.

Once workloads are migrated to the destination NSX manager, the script should be run using the ***Apply Static Group Members*** option which will add the VMs to the previously created Group(s) as needed based on the *GroupMembers.csv*. Workloads can be migrated in batches and the script can be run after each batch. The script will ignore any VMs in the list that have not been migrated or any VMs that have already been added to their respective groups.

> **NOTE**
>
> If you are migrating from a Local Manager to a Global Manager, applying static group members is covered automatically during the **Copy Groups** operation. You do not need to run the **Apply Static Group Members** option separately in this scenario.

The *GroupMembers.csv* filename and location can be modified using the ***-GrpMemberOutput*** parameter. Contents of this file get automatically deduplicated when imported, so no need to remove duplicate entries if this occurs.

### Tag Reports

Option **6 (Export Tag Report)** queries the source NSX Manager and writes two files to the `Reports` folder, each with a *YYYYMMDD_HHMMSS* timestamp in the filename (this report is also produced as part of option 1, Run Discovery):

* **VM-Tags_&lt;timestamp&gt;.csv**: Every VM with its display name, external ID and tags (each shown as `scope|tag`). Provide this file with *-VMTagInput* (or when prompted) for option **13 (Apply VM Tags)**.
* **SegmentPort-Tags_&lt;timestamp&gt;.csv**: Tagged Segment Ports mapped to their VM (VM name, BIOS UUID, device name, MAC address, Segment Port, Tags). Provide this file with *-SegmentPortTagsFile* (or when prompted) for option **17 (Apply Segment Port Tags)**. This file is only created when matching Segment Ports are found.

### Effective IPs

When option **4 (Export Effective IPs)** is run, the script writes ***EffectiveIPs.csv*** containing one row per group per effective IP that is not already covered by a static member. Columns: `Domain`, `GroupName`, `GroupId`, `EffectiveIP`.

This file is both the human-readable discovery sheet and the manifest consumed by options **5 (Add)** and **15 (Cleanup)**. Because the manifest only ever contains effective-but-not-static IPs, the Cleanup operation can never accidentally remove a pre-existing static member.

Effective IPs that are already covered by a static `IPAddressExpression` member are excluded from the manifest automatically. The exclusion logic understands:

* **Single IPs** (e.g. `10.0.0.1`)
* **CIDR blocks** (e.g. `10.0.0.0/24`, `2001:db8::/32`)
* **Dash-delimited ranges** (e.g. `10.0.0.1-10.0.0.10`)

IPv4 and IPv6 are both supported.

The filename and location can be changed with the ***-EffectiveIpOutput*** parameter.

### Migration Report

After every migration action (**Copy Groups / Services / Profile Attributes / Context Profiles / Security Policies / Copy All**, **Enable Migrated Rules** and **Cleanup Migration Tags**) and every rollback action (**Delete Copied ...** options) the script writes a self-contained HTML report to *Reports\MigrationReport_&lt;timestamp&gt;.html*. One file is created per script session and is rewritten after each action, so it always reflects everything done so far. Open it in any browser; no internet access is needed.

| Tab | Contents |
| --- | --- |
| **Overview** | Overall outcome, counts (created, updated, up to date, failed, skipped, out of sync, duplicates, warnings), source/destination NSX Manager details and versions, and a per-object-type summary. |
| **Results** | Latest outcome for every Group, Service, Context Profile, Custom Attribute, Security Policy and Rule, with status, detail and number of attempts. |
| **Issues** | Objects that **failed** (with the NSX error) or were **skipped** (for example an unsupported member type for a VPC), with a recommended action. |
| **Sync & Drift** | Existing destination objects that need to be synced: changed at the source (*Source Modified*) or edited at the destination (*Destination Modified*), including last-modified and last-sync times. |
| **Duplicates** | Objects flagged as `Duplicate`, `Duplicate-ID` or `Duplicate-Name` when copying with a **Prefix**. |
| **Warnings** | Automatic adjustments (for example Segment to VpcSubnet, category overrides, JUMP_TO_APPLICATION to ALLOW) and manual follow-up such as groups with static members. |
| **Run Details** | Migrator version, NSX versions, every script parameter and whether it was specified, defaulted or changed at runtime (passwords are masked), the domain map, and the list of actions executed. |

Delete actions appear on the **Results** tab as *Group (Delete)*, *Service (Delete)*, *Context Profile (Delete)* and *Security Policy (Delete)*, with a status of **Deleted** or **Failed** (for example, still referenced by objects the Migrator does not manage).

Tag cleanup appears on the **Results** tab as *Group Tags*, *Service Tags*, *Context Profile Tags* and *Security Policy Tags*, with a status of **Updated** (the detail lists the removed tags) or **Failed**.

When the destination is a Local Manager, objects pushed down from a Global Manager (paths under `/global-infra`) are excluded from the delete list, from Enable Migrated Rules and from Cleanup Migration Tags, because they are owned by the Global Manager. The exclusion count is shown in the console and on the **Warnings** tab.

The report only covers actions run in the current session. The *Sync & Drift* tab is the HTML equivalent of the drift CSV (*-DriftReportOutput*), which is still written.

The filename and location can be changed with the ***-HtmlReportOutput*** parameter.

### Logs

All actions executed by the Migrator are logged in ***migrator.log***. This is particularly useful for troubleshooting failed API calls because it will contain the Method, URL and JSON body.

The *migrator.log* filename and location can be modified using the ***-LogFileOutput*** parameter.

**[Back to top](#table-of-contents)**
