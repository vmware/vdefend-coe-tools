#Requires -Version 7.0
param (
	[Parameter(Mandatory)]$NsxManager,
	[Parameter(Mandatory)]$Username,
	$Password,
	$Domain = "default",
	$Federated = $false,
	$AcceptEula = $false,
	$ReportFolder = "Reports",
	$Format = "csv",
	$GroupReport = $true,
	[string[]]$VMNames,
	[string[]]$GroupNames,
	# Optional: pre-supply LM credentials as an array of hashtables with keys NsxManager, Username, Password.
	# If omitted and -Federated $true, the script will prompt interactively.
	[hashtable[]]$LocalManagers = @()
)

if ($VMNames -and $GroupNames) {
	Write-Error "Only one of -VMNames or -GroupNames can be specified."
	exit
}

Clear-Host

# Prompt for password securely if not specified in script parameter. 
If (!($Password)) {
	$PasswordPrompt = Read-Host -AsSecureString -Prompt "Enter the NSX Manager password"
	$Password = ConvertFrom-SecureString $PasswordPrompt -AsPlainText
}


# Get date to be used for exported file name. 
$date = Get-Date -format "yyyy-MM-dd_hh_mm_ss"

# Check if the ReportFolder exists, and create it if not. 
if (!(Test-Path -PathType Container $ReportFolder)) {
	New-Item -ItemType Directory -Path $ReportFolder | Out-Null
}
$DocumentName = "vDefendReport-" + $date + "." + $Format
$DocumentPath = $($ReportFolder + "/" + $DocumentName)

# Define the API path and infra path used in API calls. This will be different if the Federated NSX parameter is true. 
$apipath = "policy"
$infrapath = "infra"
# Holds all enforcement point paths discovered across all federated sites.
$EnforcementPointPaths = @()
if ($Federated) {
	$apipath = "global-manager"
	$infrapath = "global-infra"
}

# Returns the project id from a policy/rule path if the path is under a project; otherwise $null.
# Example: "/orgs/default/projects/bacon/infra/domains/default/..." returns "bacon".
Function Get-ProjectFromPath {
	param ([string]$Path)
	if ([string]::IsNullOrEmpty($Path)) { return $null }
	if ($Path -match "/orgs/default/projects/([^/]+)/") {
		return $Matches[1]
	}
	return $null
}

Function Convert-Epoch {
	param (
		[string]$epoch
	)
	
	$Converted = (Get-Date 01.01.1970) + ([System.TimeSpan]::FromMilliseconds($epoch))  
	$Converted.ToString("MM-dd-yyyy HH:mm:ss.ffffff")  
}

# Disclaimer prompt function
Function Show-EULA {
 
	$eula = "`nThe Software is provided 'as is' without warranty of any kind, either express or implied. Use at your own risk. `n"
	 
	####Construct User Prompt for proceeding with duplicates
	$Accept = New-Object System.Management.Automation.Host.ChoiceDescription '&Accept', 'Accept?'
	$decline = New-Object System.Management.Automation.Host.ChoiceDescription '&Decline', 'Decline?'
	#$skip = New-Object System.Management.Automation.Host.ChoiceDescription '&Skip', 'Skip?'
	$options = [System.Management.Automation.Host.ChoiceDescription[]](<#$overwrite,#> $Accept, $Decline)
	$title = 'Do you want to continue?'
	$message = $eula
	####
					 
	#Prompt user to decide how to proceed if a policy is duplicated
	$proceed = $host.ui.PromptForChoice($title, $message, $options, 0)
	return $proceed
}

# Call the disclaimer function and continue only if user accepts responsibility. 
if (!($AcceptEula)) {
	$response = Show-EULA
	If ($response -ne 0) {
		exit
	}
}
Clear-Host

# Function to make API calls against NSX REST API.
Function Invoke-NSXRequest {
	param (
		[string]$Method,
		[string]$NsxManager,
		[string]$Username,
		[string]$Password,
		[string]$Uri,
		[string]$Body
	)
	
	If ($Token) {
		$headers = @{
			"Authorization" = "Bearer " + $Token
			"Content-Type"  = "application/json"
		}
	}
 Else {
		$headers = @{
			"Authorization" = "Basic " + [System.Convert]::ToBase64String([System.Text.Encoding]::ASCII.GetBytes("$($Username):$($Password)"))
			"Content-Type"  = "application/json"
		}
	}
    
	$params = @{
		Method      = $Method
		Uri         = "https://$nsxManager$Uri"
		Headers     = $headers
		ContentType = "application/json"
	}
    
	if ($Body) {
		$params.Add("Body", $Body)
	}
    
	$completeResults = @()
	$results = $null
	$cursor = $null
	
	Do {
		
		If (($cursor) -and $Method -eq "GET" -and $Uri -like "*query=*") {
			$params.uri = "https://$($nsxManager)$($Uri)&cursor=$($cursor)"
		}
		Elseif (($cursor) -and $Method -eq "GET") {
			$params.uri = "https://$($nsxManager)$($Uri)?cursor=$($cursor)"
		}
		$results = Invoke-RestMethod @params -SkipCertificateCheck
		if ($null -ne $results.results) {
			$completeResults += $results.results
		}
		$cursor = $results.cursor
	} Until (!($cursor))
	
	If ($completeResults) {
		return $completeResults
	}
	ElseIf ($results.results -ne $null) {
		return $results.results
	}
	Else {
		return @()
	}
		
}

# Function to get Service Entries. May run recursively to get nested Service Entries.
Function Get-ServiceEntries {
	param (
		$SEs,
		$Services
	)
	#start-sleep
	$SEList = New-Object System.Collections.ArrayList

	Foreach ($SE in $SEs) {
 
		If ($($SE.resource_type) -eq "NestedServiceServiceEntry") {

			# Locate the nested service, and run the Get-ServiceEntries function against nested service entries. 
			$NestedService = $Services | Where-Object { $SE.nested_service_path -eq $_.path }
			$NestedSE = Get-ServiceEntries -SEs $NestedService.service_entries -Services $Services
			
			# Add Nested Service Entry hash table to SEList array
			$SEList.Add( [ordered]@{
					"Service_Name"    = $SE.display_name;
					"Service_ID"      = $SE.id;
					"Service_Type"    = $SE.resource_type;
					"Service_Entries" = $NestedSE;
				}) | out-null

		}
		Else {
			# Add Service Entry hash table to SEList array
			$SEList.Add( [ordered]@{
					"Source_Ports"      = $SE.source_ports;
					"Destination_Ports" = $SE.destination_ports;
					"L4_Protocol"       = $SE.l4_protocol;
					"ALG"               = $SE.alg;
					"Ether_Type"        = $SE.ether_type;
					"Entry_ID"          = $SE.id;
				}) | out-null
		}
	}

	Return $SEList

}

Function Format-ServiceEntriesForCsv {
	param (
		$Entries
	)
	$lines = @()
	foreach ($entry in $Entries) {
		if ($entry.Contains("Service_Entries")) {
			$lines += Format-ServiceEntriesForCsv -Entries $entry.Service_Entries
		}
		else {
			if ($entry.L4_Protocol) {
				$proto = $entry.L4_Protocol.ToLower()
				if ($entry.Source_Ports) {
					foreach ($port in $entry.Source_Ports) {
						$lines += "src_$proto$port"
					}
				}
				if ($entry.Destination_Ports) {
					foreach ($port in $entry.Destination_Ports) {
						$lines += "dst_$proto$port"
					}
				}
			}
			elseif ($entry.ALG) {
				$alg = $entry.ALG
				if ($entry.Source_Ports) {
					foreach ($port in $entry.Source_Ports) {
						$lines += "src_alg${port}_${alg}"
					}
				}
				if ($entry.Destination_Ports) {
					foreach ($port in $entry.Destination_Ports) {
						$lines += "dst_alg${port}_${alg}"
					}
				}
			}
		}
	}
	return $lines
}


Function Group-Json {
	param (
		$Groups,
		$IPs
	)

	$GroupList = New-Object System.Collections.ArrayList

	Foreach ($Group in $Groups) {
		$ExpressionList = New-Object System.Collections.ArrayList

		Foreach ($Expression in $($Group.expression)) {

			$NestedExpressionList = New-Object System.Collections.ArrayList

			Foreach ($NestedExpression in $($Expression.expressions)) {

				# Add Expression hash table to the NestedExpressionList array
				$NestedExpressionList.Add( [ordered]@{
						"Resource_Type"        = $NestedExpression.resource_type;
						"Expression_ID"        = $NestedExpression.id;
						"Conjunction_Operator" = $NestedExpression.Conjunction_Operator;
						"Member_Type"          = $NestedExpression.member_type;
						"Key"                  = $NestedExpression.key;
						"Operator"             = $NestedExpression.operator;
						"Value"                = $NestedExpression.value;
					}) | out-null
			}


			# Add Expression hash table to the ExpressionList array

			$ExpressionList.Add( [ordered]@{
					"Resource_Type"        = $Expression.resource_type;
					"Expression_ID"        = $Expression.id;
					"Conjunction_Operator" = $Expression.Conjunction_Operator;
					"Member_Type"          = $Expression.member_type;
					"Key"                  = $Expression.key;
					"Operator"             = $Expression.operator;
					"Value"                = $Expression.value;
					"Nested_Expression"    = $NestedExpressionList;
				}) | out-null
		}

		# Add Source Group hash table to the ScopeList array

		$GroupList.Add( [ordered]@{
				"Group_Name"                 = $Group.display_name;
				"Group_ID"                   = $Group.id;
				"Group_Description"          = $Group.description;
				"Group_EffectiveMembersType" = $Group.effective_member_types;
				"Group_Expression"           = $ExpressionList;

			}) | out-null

	}

	If ($IPs) {

		If ($IPs -ne "ANY") {
			$GroupList.Add( [ordered]@{
					"IPs" = $IPs;
				}) | out-null
		}
		Else {
			$GroupList = "ANY"
		}
	}

	Return $GroupList

}

# Pull required data to generate report

$ReportArray = @()
$GroupArray = @()
$Jsonlist = New-Object System.Collections.ArrayList

# If Federated mode, discover all sites, their enforcement points, and their Local Manager connection details.
# LM FQDN and username are read directly from site_connection_info returned by the GM sites API.
# Only the password needs to be prompted for each LM (it is never returned by the API).
# If -LocalManagers was pre-supplied by the caller, skip all auto-discovery and prompting.
if ($Federated) {
	Write-Host "Discovering sites and enforcement points from the Global Manager..." -ForegroundColor Cyan

	$Sites = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password -Uri "/$apipath/api/v1/$infrapath/sites")

	if ($Sites -and $Sites.Count -gt 0) {
		Write-Host "Found $($Sites.Count) site(s)." -ForegroundColor Cyan

		foreach ($Site in $Sites) {
			Write-Host "  Processing site: $($Site.display_name) (ID: $($Site.id))" -ForegroundColor Cyan

			# Collect enforcement point paths (used for group-member queries against the GM).
			$epUri = "/$apipath/api/v1/$infrapath/sites/$($Site.id)/enforcement-points"
			$EnforcementPoints = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password -Uri $epUri)

			if ($EnforcementPoints -and $EnforcementPoints.Count -gt 0) {
				foreach ($EP in $EnforcementPoints) {
					$EnforcementPointPaths += $EP.path
					Write-Host "    Found enforcement point: $($EP.display_name) - $($EP.path)" -ForegroundColor Green
				}
			}
			else {
				Write-Host "    Warning: No enforcement points found for site $($Site.id)." -ForegroundColor Yellow
			}

			# Auto-populate LocalManagers from site_connection_info when not pre-supplied.
			if ($LocalManagers.Count -eq 0) {
				if ($Site.site_connection_info -and $Site.site_connection_info.Count -gt 0) {
					# Use the first connection entry; additional entries are standby nodes.
					$connInfo = $Site.site_connection_info[0]
					$lmFqdn = $connInfo.fqdn
					$lmUser = $connInfo.username

					if (-not [string]::IsNullOrWhiteSpace($lmFqdn)) {
						Write-Host "    Local Manager discovered: $lmFqdn" -ForegroundColor Cyan
						# Always prompt for credentials — the API-returned username is shown as a
						# suggestion only; press Enter to accept it or type a different value.
						$lmUserInput = Read-Host "    Username for '$lmFqdn' (suggested: $lmUser)"
						if ([string]::IsNullOrWhiteSpace($lmUserInput)) { $lmUserInput = $lmUser }
						$lmPassSecure = Read-Host -AsSecureString "    Password for '$lmFqdn'"
						$lmPass = ConvertFrom-SecureString $lmPassSecure -AsPlainText

						$script:LocalManagers += @{
							NsxManager = $lmFqdn.Trim()
							Username   = $lmUserInput.Trim()
							Password   = $lmPass
							SiteName   = $Site.display_name
						}
						Write-Host "    Local Manager '$lmFqdn' added." -ForegroundColor Green
					}
					else {
						Write-Host "    Warning: site_connection_info for site '$($Site.display_name)' has no FQDN. Falling back to manual entry." -ForegroundColor Yellow
						$lmHost = Read-Host "    Local Manager hostname/IP for site '$($Site.display_name)'"
						if (-not [string]::IsNullOrWhiteSpace($lmHost)) {
							$lmUserFb = Read-Host "    Username for $lmHost"
							$lmPassFbSec = Read-Host -AsSecureString "    Password for $lmHost"
							$lmPassFb = ConvertFrom-SecureString $lmPassFbSec -AsPlainText
							$script:LocalManagers += @{
								NsxManager = $lmHost.Trim()
								Username   = $lmUserFb.Trim()
								Password   = $lmPassFb
								SiteName   = $Site.display_name
							}
						}
					}
				}
				else {
					# No site_connection_info at all — fall back to fully manual entry for this site.
					Write-Host "    Warning: No site_connection_info returned for site '$($Site.display_name)'. Manual entry required." -ForegroundColor Yellow
					$lmHost = Read-Host "    Local Manager hostname/IP for site '$($Site.display_name)' (leave blank to skip)"
					if (-not [string]::IsNullOrWhiteSpace($lmHost)) {
						$lmUserFb = Read-Host "    Username for $lmHost"
						$lmPassFbSec = Read-Host -AsSecureString "    Password for $lmHost"
						$lmPassFb = ConvertFrom-SecureString $lmPassFbSec -AsPlainText
						$script:LocalManagers += @{
							NsxManager = $lmHost.Trim()
							Username   = $lmUserFb.Trim()
							Password   = $lmPassFb
							SiteName   = $Site.display_name
						}
					}
				}
			}
		}

		if ($EnforcementPointPaths.Count -eq 0) {
			Write-Host "Warning: No enforcement points discovered across any site." -ForegroundColor Yellow
		}
		else {
			Write-Host "Total enforcement points discovered: $($EnforcementPointPaths.Count)" -ForegroundColor Green
		}
	}
 else {
		Write-Host "Warning: No sites found. This Global Manager may not have any local managers registered." -ForegroundColor Yellow
	}

	if ($LocalManagers.Count -eq 0) {
		Write-Host "No Local Managers could be resolved. Cannot collect VM/VIF inventory in federated mode. Exiting." -ForegroundColor Red
		exit
	}

	Write-Host "Using $($LocalManagers.Count) Local Manager(s) for VM/VIF inventory." -ForegroundColor Cyan
}

# Pull required data to generate report.
# In federated mode the GM search API does not index VM or VIF objects; those must be fetched
# directly from each Local Manager using the standard policy search endpoint.
if ($Federated) {
	$AllVMs = @()
	$AllVIFs = @()

	foreach ($lm in $LocalManagers) {
		Write-Host "  Collecting VMs from Local Manager: $($lm.NsxManager)" -ForegroundColor Cyan
		try {
			$lmVMs = (Invoke-NSXRequest -Method 'GET' -NsxManager $lm.NsxManager -Username $lm.Username -Password $lm.Password -Uri "/policy/api/v1/search/query?query=resource_type:VirtualMachine")
			if ($lmVMs) {
				# Attach the LM credential key to each VM so the group-association query can target the right LM.
				foreach ($vm in $lmVMs) {
					$vm | Add-Member -NotePropertyName "_lm_manager"  -NotePropertyValue $lm.NsxManager -Force
					$vm | Add-Member -NotePropertyName "_lm_username" -NotePropertyValue $lm.Username   -Force
					$vm | Add-Member -NotePropertyName "_lm_password" -NotePropertyValue $lm.Password   -Force
				}
				$AllVMs += $lmVMs
			}
		}
		catch {
			Write-Host "    Warning: Could not retrieve VMs from $($lm.NsxManager): $_" -ForegroundColor Yellow
		}

		Write-Host "  Collecting VIFs from Local Manager: $($lm.NsxManager)" -ForegroundColor Cyan
		try {
			$lmVIFs = (Invoke-NSXRequest -Method 'GET' -NsxManager $lm.NsxManager -Username $lm.Username -Password $lm.Password -Uri "/policy/api/v1/search/query?query=resource_type:VirtualNetworkInterface")
			if ($lmVIFs) { $AllVIFs += $lmVIFs }
		}
		catch {
			Write-Host "    Warning: Could not retrieve VIFs from $($lm.NsxManager): $_" -ForegroundColor Yellow
		}
	}

	Write-Host "Total VMs collected across all Local Managers: $($AllVMs.Count)" -ForegroundColor Green
	Write-Host "Total VIFs collected across all Local Managers: $($AllVIFs.Count)" -ForegroundColor Green
}
else {
	$AllVMs = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password -Uri "/$apipath/api/v1/search/query?query=resource_type:VirtualMachine")
	$AllVIFs = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password -Uri "/$apipath/api/v1/search/query?query=resource_type:VirtualNetworkInterface")
}
$AllPolicies = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password -Uri "/$apipath/api/v1/search/query?query=resource_type:SecurityPolicy")
$AllRules = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password -Uri "/$apipath/api/v1/search/query?query=resource_type:Rule AND parent_path:(*security-policies*)")
$AllGroups = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password -Uri "/$apipath/api/v1/search/query?query=resource_type:Group")
$AllServices = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password  -Uri "/$apipath/api/v1/$infrapath/services")
$AllProfiles = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password  -Uri "/$apipath/api/v1/$infrapath/context-profiles")

if ($VMNames) {
	Write-Host "Filtering VMs by specified names..." -ForegroundColor Cyan
	$AllVMs = $AllVMs | Where-Object { $VMNames -contains $_.display_name }
}
elseif ($GroupNames) {
	Write-Host "Filtering VMs by specified Group names..." -ForegroundColor Cyan
	$MatchingGroups = $AllGroups | Where-Object { $GroupNames -contains $_.display_name }
	$ValidVMIds = @()
	
	foreach ($Group in $MatchingGroups) {
		if ($Group.parent_path -like "/global-infra/*") {
			$groupApiPath = if ($Federated) { "global-manager" } else { "policy" }
			$groupInfraPath = "global-infra"
			$groupDomain = ($Group.parent_path -split "/")[-1]
		}
		else {
			$groupApiPath = $apipath
			$groupInfraPath = $infrapath
			$groupDomain = $Domain
		}
		
		$vmMembersBaseUri = "/$groupApiPath/api/v1/$groupInfraPath/domains/$groupDomain/groups/$($Group.id)/members/virtual-machines"
		
		if ($Federated -and $EnforcementPointPaths.Count -gt 0) {
			foreach ($ep in $EnforcementPointPaths) {
				try {
					$epVMs = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password -Uri ($vmMembersBaseUri + "?enforcement_point_path=$ep"))
					if ($epVMs) {
						$ValidVMIds += $epVMs.id
					}
				}
				catch {}
			}
		}
		else {
			try {
				$VMMembers = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password -Uri $vmMembersBaseUri)
				if ($VMMembers) {
					$ValidVMIds += $VMMembers.id
				}
			}
			catch {}
		}
	}
	
	$AllVMs = $AllVMs | Where-Object { $ValidVMIds -contains $_.external_id }
}

# Discover NSX Projects and build project-to-VM mapping so project-scoped rules only apply to VMs in that project.
# NSX Projects are a Local Manager feature only; skip this step when running against a Global Manager.
$AllProjects = @()
$ProjectVMs = @{}
if (-not $Federated) {
	try {
		$AllProjects = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password -Uri "/policy/api/v1/orgs/default/projects")
		if ($AllProjects -and $AllProjects.Count -gt 0) {
			Write-Host "Discovering VMs per NSX project ($($AllProjects.Count) project(s))..." -ForegroundColor Cyan
			foreach ($Project in $AllProjects) {
				try {
					$ProjectVMList = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password -Uri "/policy/api/v1/orgs/default/projects/$($Project.id)/infra/realized-state/virtual-machines")
					$ProjectVMs[$Project.id] = @()
					if ($ProjectVMList) {
						$ProjectVMs[$Project.id] = @($ProjectVMList | ForEach-Object { $_.external_id } | Where-Object { $null -ne $_ })
					}
				}
				catch {
					$ProjectVMs[$Project.id] = @()
				}
			}
			Write-Host "Project-to-VM mapping complete." -ForegroundColor Green
		}
	}
 catch {
		Write-Host "Could not discover NSX projects (project-scoped rule filtering will be skipped): $_" -ForegroundColor Yellow
	}
}

# Discover federation configuration for LM to determine site-specific group filtering.
# Only applicable when running against a non-federated (Local Manager) NSX instance.
$FederationSitePath = $null
if (-not $Federated) {
	try {
		$headers = @{
			"Authorization" = "Basic " + [System.Convert]::ToBase64String([System.Text.Encoding]::ASCII.GetBytes("$($Username):$($Password)"))
			"Content-Type"  = "application/json"
		}
		$FedConfig = Invoke-RestMethod -Method 'GET' -Uri "https://$NsxManager/policy/api/v1/infra/federation-config" -Headers $headers -SkipCertificateCheck
		if ($FedConfig.site_config -and $FedConfig.site_config.Count -gt 0) {
			$sitePath = $FedConfig.site_config[0].site_path
			if ($sitePath -match "/global-infra/sites/([^/]+)") {
				$FederationSitePath = $Matches[1]
				Write-Host "Detected federation site: $FederationSitePath" -ForegroundColor Cyan
			}
		}
	}
 catch {
		# Not federated or federation-config not available - expected for standalone LMs
	}
}

$RuleFields = "id", "destination_groups", "description", "logged", "scope", "action", "parent_path", "disabled", "tag", "direction", "source_groups", "destinations_excluded", "sources_excluded", "profiles", "services", "service_entries", "display_name", "_create_user", "rule_id", "sequence_number", "_last_modified_user", "_create_time", "_last_modified_time", "is_default", "ip_protocol"
$UnScopedPolicies = $AllPolicies | Where-Object { $_.scope -eq "ANY" } 
$ScopedPolicies = $AllPolicies | Where-Object { $_.scope -ne "ANY" }
$UnScopedPolicyRules = $AllRules | Where-Object { $UnScopedPolicies.path -contains $_.parent_path }
$ScopedPolicyRules = $AllRules | Where-Object { $ScopedPolicies.path -contains $_.parent_path }

# Cycle through each VM found in NSX
Foreach ($VM in $AllVMs) {

	$vNicList = New-Object System.Collections.ArrayList
	# Filter for vNICs that apply to the current VM
	$VMVIFs = $AllVIFs | Where-Object { $_.owner_vm_id -eq $VM.external_id } | Sort-Object display_name

	# Determine which NSX project(s) this VM belongs to (if any). Project-scoped rules only apply when VM is in that project.
	$VMProjectIds = @()
	foreach ($projId in $ProjectVMs.Keys) {
		if ($ProjectVMs[$projId] -contains $VM.external_id) {
			$VMProjectIds += $projId
		}
	}

	# Cycle through each vNIC for the current VM
	#Foreach ($VIF in $VMVIFs) {

	#Write-Host "Working on $($VM.display_name) - $($VIF.display_name)"
	Write-Host "Working on $($VM.display_name)"

	# Create a few arrays that will store the report data
	$TmpRuleList = @()
	$RuleArray = @()
	$PolicyArray = @()
	$PolicyList = New-Object System.Collections.ArrayList

	# Start with adding all Rules that have a scope of ANY that live in a Policy with a scope of ANY to the rule array.
	# Only include rules from global policies (not in a project) or from policies in a project this VM belongs to.
	$RuleArray += $UnScopedPolicyRules | Where-Object { $_.scope -eq "ANY" } | Where-Object {
		$ruleProj = Get-ProjectFromPath $_.parent_path
		$null -eq $ruleProj -or $VMProjectIds -contains $ruleProj
	} | Select-Object $RuleFields 

	# Pull all effective Security Groups for the current VM.
	# In federated mode, the group-association API must be called against the Local Manager
	# that owns this VM (stored in _lm_* properties added during inventory collection),
	# because the GM does not replicate per-VM realized group membership.
	$EffectiveVIFGroups = @()

	if ($Federated) {
		# Determine which LM owns this VM.
		$vmLmManager = $VM._lm_manager
		$vmLmUsername = $VM._lm_username
		$vmLmPassword = $VM._lm_password

		if ($vmLmManager) {
			$vmGroupUri = "/policy/api/v1/infra/virtual-machine-group-associations?vm_external_id=$($VM.external_id)"
			try {
				$EffectiveVIFGroups = (Invoke-NSXRequest -Method 'GET' -NsxManager $vmLmManager -Username $vmLmUsername -Password $vmLmPassword -Uri $vmGroupUri)
				if (-not $EffectiveVIFGroups) { $EffectiveVIFGroups = @() }
			}
			catch {
				Write-Host "    Warning: Could not retrieve group associations for VM '$($VM.display_name)' from $vmLmManager`: $_" -ForegroundColor Yellow
				$EffectiveVIFGroups = @()
			}
		}
		else {
			Write-Host "    Warning: No Local Manager recorded for VM '$($VM.display_name)'; skipping group-association lookup." -ForegroundColor Yellow
		}
	}
 else {
		$vmGroupBaseUri = "/$apipath/api/v1/$infrapath/virtual-machine-group-associations?vm_external_id=$($VM.external_id)"
		try {
			$EffectiveVIFGroups = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password -Uri $vmGroupBaseUri)
		}
		catch {
			$EffectiveVIFGroups = @()
		}
	}
		
	# Cycle through each Group applicable to this vNIC
	Foreach ($Group in $EffectiveVIFGroups) {
		# Add any Rules that have a scope containing this group that live in a Policy with a scope of ANY to the rule array.
		# Only include rules from global policies or from policies in a project this VM belongs to.
		$RuleArray += $UnScopedPolicyRules | Where-Object { $_.scope -contains $group.path } | Where-Object { $_.disabled -eq $False } | Where-Object {
			$ruleProj = Get-ProjectFromPath $_.parent_path
			$null -eq $ruleProj -or $VMProjectIds -contains $ruleProj
		} | Select-Object $RuleFields

		# Add any Policies that have a scope containing this group to the policy array. Only include global policies or policies in a project this VM belongs to.
		$PolicyArray += $ScopedPolicies | Where-Object { $_.scope -contains $group.path } | Where-Object {
			$polProj = Get-ProjectFromPath $_.path
			$null -eq $polProj -or $VMProjectIds -contains $polProj
		}
	}

	# Cycle through each policy in the policy array
	Foreach ($Policy in $PolicyArray) {
		# Add all rules for this policy to the rule array 
		$RuleArray += $ScopedPolicyRules | Where-Object { $_.parent_path -eq $Policy.path } | Select-Object $RuleFields
	}

	# Cycle through all rules in the rule array 
	Foreach ($Rule in ($RuleArray | Sort-Object -Unique rule_id) ) {
		# Identify the applicable policy for this rule
		$RulePolicy = $AllPolicies | Where-Object { $_.path -eq $Rule.parent_path }
		# Identify the applicable services for this rule 
		$RuleServices = $AllServices | Where-Object { $Rule.services -contains $_.path } 
		# Identify the applicable context profiles for this rule 
		$RuleProfiles = $AllProfiles | Where-Object { $Rule.profiles -contains $_.path } 
		# Identify the applicable groups for this rule
		$RuleScopeGroups = $AllGroups |  Where-Object { $Rule.scope -contains $_.path } 
		$RuleScopeAny = $Rule.scope | Where-Object { $_ -notmatch "groups" }
		$RuleSourceGroups = $AllGroups |  Where-Object { $Rule.source_groups -contains $_.path }
		$RuleSourceIPs = $Rule.source_groups | Where-Object { $_ -notmatch "groups" }
		$RuleDestinationGroups = $AllGroups |  Where-Object { $Rule.destination_groups -contains $_.path }
		$RuleDestinationIPs = $Rule.destination_groups | Where-Object { $_ -notmatch "groups" }

		# Create a temp powershell object to store all applicable properties
		$TmpCriteria = New-Object psobject -Property @{
			VM                        = $VM.display_name
			#vNIC = $VIF.display_name
			vNIC                      = $VMVIFs.display_name -join ", "
			#MAC_Address = $VIF.mac_address
			MAC_Address               = $VMVIFs.mac_address -join ", "
			#IP = $VIF.ip_address_info.ip_addresses -join ", "
			IP                        = $VMVIFs.ip_address_info.ip_addresses -join ", "
			ESXi_Host                 = $VM.source.target_display_name
			Rule_ID                   = $Rule.rule_id
			Rule_PathID               = $Rule.id
			Rule_Name                 = $Rule.display_name
			Rule_Sequence             = $Rule.sequence_number
			Rule_Scope                = if ($RuleScopeGroups) { ($RuleScopeGroups.display_name) -join ", " } Else { "ANY" }
			Rule_ScopeRaw             = $RuleScopeGroups 
			Rule_Source               = ($($RuleSourceGroups.display_name -join ", "), $($RuleSourceIPs -join ", ") -join ", ").trim(", ")
			Rule_SourceRaw            = $RuleSourceGroups
			Rule_SourceIPs            = $RuleSourceIPs -join ", "
			Rule_Source_Excluded      = $Rule.sources_excluded
			Rule_Destination          = ($($RuleDestinationGroups.display_name -join ", "), $($RuleDestinationIPs -join ", ") -join ", ").trim(", ")
			Rule_DestinationRaw       = $RuleDestinationGroups 
			Rule_DestinationIPs       = $RuleDestinationIPs -join ", "
			Rule_Destination_Excluded = $Rule.destinations_excluded
			Rule_Services             = if ($RuleServices -or $Rule.service_entries) {
				$formattedSvcList = @()
				if ($RuleServices) {
					foreach ($svc in $RuleServices) {
						$svcLines = @($svc.display_name)
						$entries = Get-ServiceEntries -SEs $svc.service_entries -Services $AllServices
						$svcLines += Format-ServiceEntriesForCsv -Entries $entries
						$formattedSvcList += ($svcLines -join "`n")
					}
				}
				if ($Rule.service_entries) {
					$svcLines = @("Raw Port-Protocols")
					$entries = Get-ServiceEntries -SEs $Rule.service_entries -Services $AllServices
					$svcLines += Format-ServiceEntriesForCsv -Entries $entries
					$formattedSvcList += ($svcLines -join "`n")
				}
				$formattedSvcList -join "`n`n"
			}
			Else { "ANY" }
			Rule_ServicesRaw          = $RuleServices
			Rule_RawServiceEntries    = $Rule.service_entries
			Rule_Profiles             = if ($RuleProfiles) { ($RuleProfiles.display_name) -join ", " } Else { "ANY" }
			Rule_ProfilesRaw          = $Rule.profiles
			Rule_Direction            = $Rule.direction
			Rule_Action               = $Rule.action
			Rule_Description          = $Rule.description
			Policy_Name               = $RulePolicy.display_name
			Policy_Path               = $RulePolicy.path
			Policy_PathID             = $RulePolicy.id
			Policy_Sequence           = $RulePolicy.sequence_number
			Policy_Category           = $RulePolicy.category
			Rule_Logged               = $Rule.logged
			Rule_Tag                  = $Rule.tag
			Rule_CreatedBy            = $Rule._create_user
			Rule_Created              = (Convert-Epoch -epoch $Rule._create_time)
			Rule_ModifiedBy           = $Rule._last_modified_user
			Rule_Modified             = (Convert-Epoch -epoch $Rule._last_modified_time)
			Rule_IsDefault            = $Rule.is_default
			Rule_IPProtocol           = $Rule.ip_protocol
		}
		# Write the temp powershell object to the temp rule array
		$TmpRuleList += $TmpCriteria
	}

	# Sort the rules by category to align with how NSX enforces the rules
	Foreach ($Category in "Emergency", "Infrastructure", "Environment", "Application") {
		# Sort the policy sequence, followed by the rule sequence. This will result in an ordered output that algins with the NSX UI
		$SortedRules = $TmpRuleList | Where-Object { $_.Policy_Category -eq $Category } | Sort-Object -Unique Rule_ID | Sort-Object Policy_Sequence, Rule_Sequence

			

		# Add the sorted Rules to the final Report array.
		If ($SortedRules) {

			# If JSON is the selected format, compile a nested JSON data structure for Policies & Rules
			If ($Format -eq "json") {

				# Cycle through each unique Policy
				Foreach ($UniquePolicy in ($SortedRules | Sort-Object -Unique Policy_PathID | Sort-Object Policy_Sequence)) {
					$UniquePolicyRules = $SortedRules | Where-Object { $_.Policy_PathID -eq $UniquePolicy.Policy_PathID } | Sort-Object Rule_Sequence
					$RuleList = New-Object System.Collections.ArrayList

					# Cycle through each unique Rule within the Policy
					Foreach ($UniquePolicyRule in $UniquePolicyRules) {
						$ServiceList = New-Object System.Collections.ArrayList
						$ScopeList = Group-Json -Groups $UniquePolicyRule.Rule_ScopeRaw
						$SourceList = Group-Json -Groups $UniquePolicyRule.Rule_SourceRaw -IPs $UniquePolicyRule.Rule_SourceIPs

						$DestinationList = Group-Json -Groups $UniquePolicyRule.Rule_DestinationRaw -IPs $UniquePolicyRule.Rule_DestinationIPs

						# Cycle through each unique Service within the Rule
						Foreach ($UniqueService in $($UniquePolicyRule.Rule_ServicesRaw)) {

							$ServiceEntryList = Get-ServiceEntries -SEs $UniqueService.service_entries -Services $AllServices
								
							# Add Service hash table to ServiceList array
							$ServiceList.Add( [ordered]@{
									"Service_Name"    = $UniqueService.display_name;
									"Service_ID"      = $UniqueService.id;
									"Service_Type"    = $UniqueService.service_type;
									"Service_Entries" = $ServiceEntryList;
								}) | out-null
						} 

						if ($UniquePolicyRule.Rule_RawServiceEntries) {
							$ServiceEntryList = Get-ServiceEntries -SEs $UniquePolicyRule.Rule_RawServiceEntries -Services $AllServices
							$ServiceList.Add( [ordered]@{
									"Service_Name"    = "Raw Port-Protocols";
									"Service_ID"      = "Raw Port-Protocols";
									"Service_Type"    = "Raw Port-Protocols";
									"Service_Entries" = $ServiceEntryList;
								}) | out-null
						} 

						# Add Rule hash table to RuleList array
						$RuleList.Add( [ordered]@{
								"Rule_Name"                 = $UniquePolicyRule.Rule_Name;
								"Rule_Path"                 = $UniquePolicyRule.Rule_Path;
								"Rule_PathID"               = $UniquePolicyRule.Rule_PathID;
								"Rule_Sequence"             = $UniquePolicyRule.Rule_Sequence;
								"Rule_ID"                   = $UniquePolicyRule.Rule_ID;
								"Rule_Scope"                = $ScopeList;
								"Rule_Source"               = $SourceList;
								"Rule_Source_Excluded"      = $UniquePolicyRule.Rule_Source_Excluded;
								"Rule_Destination"          = $DestinationList;
								"Rule_Destination_Excluded" = $UniquePolicyRule.Rule_Destination_Excluded;
								"Rule_Services"             = If ($ServiceList) { $ServiceList } Else { "ANY" };
								"Rule_Profiles"             = $UniquePolicyRule.Rule_Profiles;
								"Rule Direction"            = $UniquePolicyRule.Rule_Direction;
								"Rule_Action"               = $UniquePolicyRule.Rule_Action;
								"Rule_Description"          = $UniquePolicyRule.Rule_Description;
								"Rule_Logged"               = $UniquePolicyRule.Rule_Logged;
								"Rule_Tag"                  = $UniquePolicyRule.Rule_Tag;
								"Rule_CreatedDate"          = $UniquePolicyRule.Rule_CreatedDate;
								"Rule_CreatedBy"            = $UniquePolicyRule.Rule_CreatedBy;
								"Rule_ModifiedDate"         = $UniquePolicyRule.Rule_ModifiedDate
								"Rule_ModifiedBy"           = $UniquePolicyRule.Rule_ModifiedBy;
								"Rule_IsDefault"            = $UniquePolicyRule.Rule_IsDefault;
								"Rule_IPProtocol"           = $UniquePolicyRule.Rule_IPProtocol;							
								
							}) | out-null

					}

					# Add Policy hash table to PolicyList array
					$PolicyList.Add( [ordered]@{
							"Policy"          = $UniquePolicy.Policy_Name;
							"Policy_Path"     = $UniquePolicy.Policy_Path;
							"Policy_PathID"   = $UniquePolicy.Policy_PathID;
							"Category"        = $UniquePolicy.Policy_Category;
							"Policy_Sequence" = $UniquePolicy.Policy_Sequence;
							"Rules"           = $RuleList;
						}) | out-null

				}
			}
			
			# If Format is CSV, Add SortedRules for this VM to the final ReportArray
			If ($Format -eq "csv") {
				$ReportArray += $SortedRules
			}
				
		}
	}


	# Add VM properties if JSON is the selected format
	If ($Format -eq "json") {
		$VMJson = [ordered]@{
			"VM_Name"       = $VM.display_name;
			"Guest_Name"    = $VM.guest_info.computer_name;
			"Guest_OS"      = $VM.guest_info.os_name;
			"ESXi_Host"     = $VM.source.target_display_name;
			"Tags"          = $VM.tags;
			"IPs"           = $($VMVIFs.ip_address_info.ip_addresses);
			"MAC_Addresses" = $($VMVIFs.mac_address);
			#"vNICs"=$vNicList;
			"Policies"      = $PolicyList;
		}
		$Jsonlist.Add($VMJson) | out-null
	}
}

If ($GroupReport) {
	$GroupList = New-Object System.Collections.ArrayList
	# In federated mode all groups live under /global-infra/domains/<site-id>; include every
	# domain under global-infra rather than hard-coding "default" or a single site path.
	# In non-federated mode keep the existing behaviour: match the configured domain and any
	# global-infra domain this LM is registered to via federation-config.
	$FilteredGroups = $AllGroups | Where-Object {
		if ($Federated) {
			$_.parent_path -like "/global-infra/domains/*"
		}
		else {
			$_.parent_path -eq "/$infrapath/domains/$domain" -or
			$_.parent_path -eq "/global-infra/domains/default" -or
			($FederationSitePath -and $_.parent_path -eq "/global-infra/domains/$FederationSitePath")
		}
	} | Sort-Object ID
	Foreach ($Group in $FilteredGroups) {

		Write-Host "Working on Group $($Group.display_name)"

		# Determine the correct API path based on the group's parent_path.
		# On a non-federated LM, global-infra groups are queried via /policy/api/v1/global-infra/...
		# On a federated GM, global-infra groups are queried via /global-manager/api/v1/global-infra/...
		if ($Group.parent_path -like "/global-infra/*") {
			$groupApiPath = if ($Federated) { "global-manager" } else { "policy" }
			$groupInfraPath = "global-infra"
			# Extract domain from parent_path (e.g., "/global-infra/domains/default" -> "default")
			$groupDomain = ($Group.parent_path -split "/")[-1]
		}
		else {
			$groupApiPath = $apipath
			$groupInfraPath = $infrapath
			$groupDomain = $domain
		}

		# Build base URIs for group member queries
		$ipMembersBaseUri = "/$groupApiPath/api/v1/$groupInfraPath/domains/$groupDomain/groups/$($Group.id)/members/ip-addresses"
		$vmMembersBaseUri = "/$groupApiPath/api/v1/$groupInfraPath/domains/$groupDomain/groups/$($Group.id)/members/virtual-machines"

		# In federated mode, query each enforcement point and union the results.
		if ($Federated -and $EnforcementPointPaths.Count -gt 0) {
			$IPMembersList = [System.Collections.Generic.List[object]]::new()
			$VMMembersList = [System.Collections.Generic.List[object]]::new()

			foreach ($ep in $EnforcementPointPaths) {
				try {
					$epIPs = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password -Uri ($ipMembersBaseUri + "?enforcement_point_path=$ep"))
					foreach ($ip in $epIPs) {
						if ($IPMembersList -notcontains $ip) { $IPMembersList.Add($ip) }
					}
				}
				catch {}

				try {
					$epVMs = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password -Uri ($vmMembersBaseUri + "?enforcement_point_path=$ep"))
					# Deduplicate by display_name. The members endpoint does not populate
					# external_id, so that field cannot be used for deduplication.
					foreach ($v in $epVMs) {
						$alreadyAdded = $false
						foreach ($existing in $VMMembersList) {
							if ($existing.display_name -eq $v.display_name) { $alreadyAdded = $true; break }
						}
						if (-not $alreadyAdded) { $VMMembersList.Add($v) }
					}
				}
				catch {}
			}

			$IPMembers = if ($IPMembersList.Count -gt 0) { $IPMembersList.ToArray() } else { $null }
			$VMMembers = if ($VMMembersList.Count -gt 0) { $VMMembersList.ToArray() } else { $null }
		}
		else {
			try {
				$IPMembers = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password -Uri $ipMembersBaseUri)
			}
			catch {
				$IPMembers = $null
			}

			try {
				$VMMembers = (Invoke-NSXRequest -Method 'GET' -NsxManager $NsxManager -Username $Username -Password $Password -Uri $vmMembersBaseUri)
			}
			catch {
				$VMMembers = $null
			}
		}

		If ($IPMembers.result_count -eq 0) {
			$IPMembers = $null
		}

		If ($Format -eq "json") {
			$GroupList.Add( [ordered]@{
					"Group" = $Group.display_name;
					"ID"    = $Group.ID;
					"VMs"   = $VMMembers.display_name;
					"IPs"   = $IPMembers
				}) | out-null
		}
		Else {
			$TmpCriteria = New-Object psobject -Property @{
				Group = $Group.display_name
				ID    = $Group.id 
				VMs   = ($VMMembers.display_name) -join ", "
				IPs   = ($IPMembers) -join ", "
			}
			$GroupArray += $TmpCriteria
		}
		
	}

	$GroupArray = $GroupArray | Select-Object Group, ID, VMs, IPs
}

# Generate Rule Report based on selected Format
If ($Format -eq "json") {
	$Jsonlist  | ConvertTo-Json -Depth 15 | Out-File $ReportFolder\Rules-$date.json
	If ($GroupReport) {
		$GroupList | ConvertTo-Json -Depth 10 | Out-File $ReportFolder\Groups-$date.json
	}
	
}
Else {
	$ReportArray = $ReportArray | Select-Object VM, vNIC, MAC_Address, IP, ESXi_Host, Policy_Category, Policy_Name, Policy_Sequence, Rule_Name, Rule_Sequence, Rule_ID, Rule_Scope, Rule_Source, Rule_SourceIPs, Rule_Source_Excluded, Rule_Destination, Rule_DestinationIPs, Rule_Destination_Excluded, Rule_Services, Rule_Profiles, Rule_Direction, Rule_Action, Rule_Description, Rule_Logged, Rule_Tag, Rule_CreatedBy, Rule_Created, Rule_ModifiedBy, Rule_Modified, Rule_IsDefault, Rule_IPProtocol
	$ReportArray | Export-Csv $ReportFolder\Rules-$date.csv -NoTypeInformation

	If ($GroupReport) {
		$GroupArray | Export-Csv $ReportFolder\Groups-$date.csv -NoTypeInformation
	}
}

# Print to screen the report location
$RReportLocation = Get-ChildItem $ReportFolder\Rules-$date.$Format
Write-Host
Write-Host "Rules exported to $($RReportLocation.FullName)" -ForegroundColor Green

If ($GroupReport) {
	$GReportLocation = Get-ChildItem $ReportFolder\Groups-$date.$Format
	Write-Host "Groups exported to $($GReportLocation.FullName)" -ForegroundColor Green
}


