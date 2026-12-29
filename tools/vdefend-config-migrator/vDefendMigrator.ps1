#Requires -Version 7.2

# vDefend Configuration Migration Script

param (
	[Parameter(Mandatory)][string]$SourceNsxManager,
	[Parameter(Mandatory)][string]$SourceUsername,
	[string]$SourcePassword,
	[string]$SourceDomain = "default",
	[boolean]$SourceGlobal = $false,
	[Parameter(Mandatory)][string]$DestinationNsxManager,
	[Parameter(Mandatory)][string]$DestinationUsername,
	[string]$DestinationPassword,
	[string]$DestinationDomain = "default",
	[boolean]$DestinationGlobal = $false,
	[string]$DeleteUser = $DestinationUsername,
	[string]$GrpMemberOutput = "Reports\GroupMembers.csv",
	[string]$EffectiveIpOutput = "Reports\EffectiveIPs.csv",
	[string]$LogFileOutput = "migrator.log",
	[string]$Prefix = $null,
	[boolean]$DisableRules = $true,
	[string]$VMTagInput,
	[string]$SegmentPortTagsFile,
	[boolean]$StopOnError = $true,
	[string]$DestinationOrg,
	[string]$DestinationProject,
	[string]$DestinationVpc,
	[ValidateSet('ReportOnly', 'AutoUpdate')][string]$SyncMode = 'ReportOnly',
	[string]$DriftReportOutput = "Reports\DriftReport.csv",
	[string]$HtmlReportOutput = "Reports\MigrationReport.html",
	[string[]]$SecurityPolicyNames,
	[string]$SecurityPolicyFile,
	[string]$PolicyDependencyOutput = "Reports\PolicyDependencies.csv",
	[switch]$VerboseOutput
)

Clear-Host

if (!(Test-Path -PathType Container "Reports")) {
	New-Item -ItemType Directory -Path "Reports" | Out-Null
}

if ($DriftReportOutput -eq "Reports\DriftReport.csv") {
	$DriftReportOutput = "Reports\DriftReport_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
}

if ($GrpMemberOutput -eq "Reports\GroupMembers.csv") {
	$GrpMemberOutput = "Reports\GroupMembers_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
}

if ($EffectiveIpOutput -eq "Reports\EffectiveIPs.csv") {
	$EffectiveIpOutput = "Reports\EffectiveIPs_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
}

if ($HtmlReportOutput -eq "Reports\MigrationReport.html") {
	$HtmlReportOutput = "Reports\MigrationReport_$(Get-Date -Format 'yyyyMMdd_HHmmss').html"
}

if ($PolicyDependencyOutput -eq "Reports\PolicyDependencies.csv") {
	$PolicyDependencyOutput = "Reports\PolicyDependencies_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
}

# ---- State used to build the HTML migration report -------------------------------------------
$script:ToolVersion = "2.2.0"
$script:ReportStart = Get-Date
$script:ScriptParamNames = @($MyInvocation.MyCommand.Parameters.Keys | Where-Object { $_ -notin [System.Management.Automation.PSCmdlet]::CommonParameters -and $_ -notin [System.Management.Automation.PSCmdlet]::OptionalCommonParameters })
$script:BoundParamNames = @($PSBoundParameters.Keys)
$script:InitialParamValues = @{}
foreach ($paramName in $script:ScriptParamNames) {
	$script:InitialParamValues[$paramName] = Get-Variable -Name $paramName -ValueOnly -ErrorAction SilentlyContinue
}
$script:MigrationResults = [System.Collections.Generic.List[object]]::new()
$script:MigrationNotes = [System.Collections.Generic.List[object]]::new()
$script:ActionHistory = [System.Collections.Generic.List[object]]::new()
$script:CurrentRun = 0
$script:CurrentAction = ""
$script:ActionStart = Get-Date
$script:ActionResultStart = 0
$script:ActionNoteStart = 0
$script:LastRequestFailed = $false
$script:LastRequestError = $null
# Selective Security Policy migration state (option 11 -> Select)
$script:PolicySelections = [System.Collections.Generic.List[object]]::new()
$script:RequiredByMap = $null

If (!($SourcePassword)) {
	$PasswordPrompt = Read-Host -AsSecureString -Prompt "Enter the source NSX Manager password"
	$SourcePassword = ConvertFrom-SecureString $PasswordPrompt -AsPlainText
}

If (!($DestinationPassword)) {
	$PasswordPrompt = Read-Host -AsSecureString -Prompt "Enter the destination NSX Manager password"
	$DestinationPassword = ConvertFrom-SecureString $PasswordPrompt -AsPlainText
}

$srcapipath = "policy"
$srcinfrapath = "infra"
$script:dstapipath = "policy"
$script:dstinfrapath = "infra"
$script:DestMode = "default"
$script:DestVpcBase = $null
$script:ShareName = "vDefend_Migrator_Share"

if ($SourceGlobal) {
	$srcapipath = "global-manager"
	$srcinfrapath = "global-infra"
}

$Global:DomainMap = New-Object psobject -Property @{
	SourceDomainID      = $SourceDomain
	DestinationDomainID = $DestinationDomain
}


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


# Function to make API calls

Function Invoke-NSXRequest {
	param (
		[string]$Method,
		[string]$NsxManager,
		[string]$Username,
		[string]$Password,
		[string]$Uri,
		[string]$Body,
		[string]$Token,
		[switch]$PassThruError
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
    
	if ($VerboseOutput -and ($Method -eq 'PATCH' -or $Method -eq 'POST')) {
		Write-Host "API Call: $Method https://$nsxManager$Uri" -ForegroundColor Cyan
		if ($Body) {
			Write-Host "Body: $Body" -ForegroundColor Cyan
		}
	}
    
	$script:LastRequestFailed = $false
	$script:LastRequestError = $null
	Try {
		$completeResults = @()
		$results = $null
		$cursor = $null
		
		Do {
		
			If (($cursor) -and $Method -eq "GET" -and $Uri.Contains("?")) {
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
		ElseIf ($null -ne $results.results) {
			return $results.results
		}
		ElseIf ($null -ne $results -and $Method -eq 'GET') {
			# Single-object GET response (no results array) — return the object directly.
			# Without this, single-object GETs silently returned @() and callers could not
			# read properties (e.g. $newGroup.expression) on the response.
			return $results
		}
		Else {
			return @()
		}
		
	}
 Catch {
		# Capture ErrorRecord immediately so subsequent operations cannot overwrite $_ later
		$_capturedErrRecord = $_
		$script:LastRequestFailed = $true
		$script:LastRequestError = $_capturedErrRecord.ErrorDetails.Message
		if (-not $script:LastRequestError) { $script:LastRequestError = $_capturedErrRecord.Exception.Message }
		Try {
			$parsedForReport = $script:LastRequestError | ConvertFrom-Json -ErrorAction Stop
			if ($parsedForReport.error_message) { $script:LastRequestError = "[$($parsedForReport.error_code)] $($parsedForReport.error_message)" }
		}
		Catch { }
		If ($PassThruError) {
			# Caller handles errors programmatically — parse and return a structured object
			# without alarming the user with red console output.
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Encountered Error while making a $($_capturedErrRecord.TargetObject.Method) against URI $($_capturedErrRecord.TargetObject.RequestUri.originalstring)")
			Add-Content -Path $LogFileOutput -Value $_capturedErrRecord.ErrorDetails.message
			Try {
				$parsedError = $_capturedErrRecord.ErrorDetails.message | ConvertFrom-Json
				return [PSCustomObject]@{
					IsError       = $true
					error_code    = [int]$parsedError.error_code
					error_message = $parsedError.error_message
					httpStatus    = $parsedError.httpStatus
				}
			}
			Catch {
				return [PSCustomObject]@{
					IsError       = $true
					error_code    = 0
					error_message = $_.Exception.Message
					httpStatus    = 'UNKNOWN'
				}
			}
		}
		Else {
			# Output the Error and Log to a file
			Write-Host
			Write-host -f red "Encountered Error while making a $($_capturedErrRecord.TargetObject.Method) call against URI $($_capturedErrRecord.TargetObject.RequestUri.originalstring)" 
			Write-host -f red $_capturedErrRecord.ErrorDetails.message
			Write-host
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Encountered Error while making a $($_capturedErrRecord.TargetObject.Method) against URI $($_capturedErrRecord.TargetObject.RequestUri.originalstring)")
			If ($Body) { Add-Content -Path $LogFileOutput -Value ($Body + "`r`n") }
			Add-Content -Path $LogFileOutput -Value $_capturedErrRecord.Exception.Message
			Add-Content -Path $LogFileOutput -Value $_capturedErrRecord.ErrorDetails.message
			If ($StopOnError) {
				Write-Host "Pausing script because the StopOnError script parameter is set to true." -ForegroundColor Yellow
				$null = Read-Host "Press Enter to continue the script or press CTRL + C to abort"
			}
		}
	}
}

# ---------------------------------------------------------------------------
# Migration result tracking (feeds the HTML migration report)
# ---------------------------------------------------------------------------

# Record the outcome of a single object (Group, Service, Context Profile, Security Policy, Rule, ...)
Function Add-MigrationResult {
	param (
		[string]$ObjectType,
		[string]$SourceName,
		[string]$DestinationName = "",
		[string]$Status,
		[string]$Detail = "",
		[string]$Duplicate = "",
		[string]$SourceModified = "",
		[string]$DestinationModified = "",
		[string]$LastSync = "",
		[string]$RequiredBy = ""
	)
	# During a selective policy migration, annotate each result with the selected policies that required it
	if (-not $RequiredBy -and $script:RequiredByMap) {
		$rbKey = "$ObjectType|$SourceName"
		if ($ObjectType -like 'Service (*') { $rbKey = "Service|$SourceName" }
		if ($ObjectType -eq 'Rule') { $rbKey = "Security Policy|$(($SourceName -split ' \| ')[0])" }
		if ($script:RequiredByMap.ContainsKey($rbKey)) { $RequiredBy = (@($script:RequiredByMap[$rbKey]) | Sort-Object -Unique) -join ', ' }
	}
	$script:MigrationResults.Add([PSCustomObject]@{
			Run                 = $script:CurrentRun
			Action              = $script:CurrentAction
			Time                = Get-Date
			ObjectType          = $ObjectType
			SourceName          = $SourceName
			DestinationName     = $DestinationName
			Status              = $Status
			Detail              = $Detail
			Duplicate           = $Duplicate
			SourceModified      = $SourceModified
			DestinationModified = $DestinationModified
			LastSync            = $LastSync
			RequiredBy          = $RequiredBy
		})
}

# Record the outcome of a PATCH/POST call. Must be called immediately after the Invoke-NSXRequest call
# it describes, because it reads the failure state of the most recent request.
Function Add-PatchResult {
	param (
		[string]$ObjectType,
		[string]$SourceName,
		[string]$DestinationName = "",
		[bool]$Existing = $false,
		[string]$Duplicate = "",
		[string]$Detail = ""
	)
	if ($script:LastRequestFailed) {
		$failDetail = "$script:LastRequestError"
		if ($Detail) { $failDetail = "$Detail $failDetail".Trim() }
		Add-MigrationResult -ObjectType $ObjectType -SourceName $SourceName -DestinationName $DestinationName -Status 'Failed' -Detail $failDetail -Duplicate $Duplicate
	}
	else {
		$okStatus = if ($Existing) { 'Updated' } else { 'Created' }
		Add-MigrationResult -ObjectType $ObjectType -SourceName $SourceName -DestinationName $DestinationName -Status $okStatus -Detail $Detail -Duplicate $Duplicate
	}
}

# Record a warning / adjustment / manual follow-up that should be called out in the report
Function Add-MigrationNote {
	param (
		[ValidateSet('Info', 'Warning', 'Error')][string]$Severity = 'Warning',
		[string]$ObjectType = "",
		[string]$Name = "",
		[string]$Message
	)
	$script:MigrationNotes.Add([PSCustomObject]@{
			Run        = $script:CurrentRun
			Action     = $script:CurrentAction
			Time       = Get-Date
			Severity   = $Severity
			ObjectType = $ObjectType
			Name       = $Name
			Message    = $Message
		})
}

# Return the Migrator duplicate marker (Duplicate / Duplicate-ID / Duplicate-Name) from a tag collection, if any
Function Get-DuplicateTag {
	param ($Tags)
	$dup = @($Tags | Where-Object { $_.scope -match '^Mig-(Group|Service|Profile)$' -and $_.tag -like 'Duplicate*' }) | Select-Object -First 1
	if ($dup) { return [string]$dup.tag }
	return ""
}

# Mark the start of a tracked menu action (used to group results in the report)
Function Start-MigrationAction {
	param ([string]$Name)
	$script:CurrentRun++
	$script:CurrentAction = $Name
	$script:ActionStart = Get-Date
	$script:ActionResultStart = $script:MigrationResults.Count
	$script:ActionNoteStart = $script:MigrationNotes.Count
}

# Mark the end of a tracked menu action, store it in the run history and (re)write the HTML report
Function Complete-MigrationAction {
	$added = @($script:MigrationResults | Select-Object -Skip $script:ActionResultStart)
	$script:ActionHistory.Add([PSCustomObject]@{
			Run       = $script:CurrentRun
			Action    = $script:CurrentAction
			Started   = $script:ActionStart
			Finished  = Get-Date
			Objects   = $added.Count
			Succeeded = @($added | Where-Object { $_.Status -in 'Created', 'Updated', 'Enabled' }).Count
			Failed    = @($added | Where-Object { $_.Status -in 'Failed', 'Skipped' }).Count
			Drift     = @($added | Where-Object { $_.Status -like 'Drift*' }).Count
			Notes     = $script:MigrationNotes.Count - $script:ActionNoteStart
		})
	Export-MigrationReport
}

Function Test-ObjectDrift {
	param (
		[Parameter(Mandatory = $true)]
		$SourceObject,
		
		[Parameter(Mandatory = $true)]
		$DestinationObject,
		
		[Parameter(Mandatory = $true)]
		[string]$DestinationUsername
	)

	$driftState = @{
		SourceDrift = $false
		DestinationDrift = $false
	}

	# 1. Check for manual destination drift
	if ($DestinationObject._last_modified_user -ne $DestinationUsername) {
		$driftState.DestinationDrift = $true
	}

	# 2. Check for source drift using the Migrator-LastSync tag
	$lastSyncTag = $DestinationObject.tags | Where-Object { $_.scope -eq "Migrator-LastSync" }
	
	if (-not $lastSyncTag) {
		# If the tag is missing, we assume source drift to force an update/tagging
		$driftState.SourceDrift = $true
	}
	else {
		$lastSyncTime = [long]$lastSyncTag.tag
		if ([long]$SourceObject._last_modified_time -gt $lastSyncTime) {
			$driftState.SourceDrift = $true
		}
		
		if ($driftState.SourceDrift -or $driftState.DestinationDrift) {
			# Log the evaluation to help diagnose drift issues
			$msg = "[Drift Debug] '$($SourceObject.display_name)' - Source Time: $($SourceObject._last_modified_time), Dest Tag Time: $lastSyncTime, SourceDrift: $($driftState.SourceDrift)"
			Add-Content -Path "migrator.log" -Value $("[" + (Get-Date) + "] " + $msg)
		}
	}

	return $driftState
}

# Copy all Groups

Function Invoke-CopyGroups {
	param (
		# Optional: only copy these source group paths (ordered children-first). $null = copy all groups.
		[string[]]$IncludeGroupPaths = $null
	)
	$groupFilter = $null
	$groupFilterOn = ($null -ne $IncludeGroupPaths)
	$groupOrder = @{}
	if ($null -ne $IncludeGroupPaths) {
		$groupFilter = [System.Collections.Generic.HashSet[string]]::new([string[]]@($IncludeGroupPaths))
		for ($gi = 0; $gi -lt $IncludeGroupPaths.Count; $gi++) { if (-not $groupOrder.ContainsKey($IncludeGroupPaths[$gi])) { $groupOrder[$IncludeGroupPaths[$gi]] = $gi } }
	}
	Write-Host "Copying Groups..." -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Copying Groups...")

	#create vmmember array to track objects (VMs, Segments, Ports, etc) that are static members of a group
	$AllObjectMembers = @()
	If (-not $SourceGlobal) {
		$SourceVIFs = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/search/query?query=resource_type:VirtualNetworkInterface")
		$SourceVMs = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/search/query?query=resource_type:VirtualMachine")
	}
	
	$IsSourceRegisteredSite = $false
	$IsDestinationRegisteredSite = $false
	If ($DestinationGlobal) {
		Try {
			$SourceIPs = [System.Net.Dns]::GetHostAddresses($SourceNsxManager).IPAddressToString
			$Sites = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/sites"
			foreach ($site in $sites) {
				foreach ($connInfo in $site.site_connection_info) {
					if ($connInfo.fqdn) {
						$SiteIPs = [System.Net.Dns]::GetHostAddresses($connInfo.fqdn).IPAddressToString
						if (($SourceIPs | Where-Object { $_ -in $SiteIPs })) {
							$IsSourceRegisteredSite = $true
							break
						}
					}
					if ($connInfo.ip_addresses) {
						foreach ($ip in $connInfo.ip_addresses) {
							if ($SourceIPs -contains $ip) {
								$IsSourceRegisteredSite = $true
								break
							}
						}
					}
				}
				if ($IsSourceRegisteredSite) { break }
			}
		}
		Catch {
			Write-Host "Warning: Could not resolve IP/FQDN for site comparison." -ForegroundColor Yellow
		}
	}
	If ($SourceGlobal) {
		Try {
			$DestinationIPs = [System.Net.Dns]::GetHostAddresses($DestinationNsxManager).IPAddressToString
			$Sites = Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/sites"
			foreach ($site in $sites) {
				foreach ($connInfo in $site.site_connection_info) {
					if ($connInfo.fqdn) {
						$SiteIPs = [System.Net.Dns]::GetHostAddresses($connInfo.fqdn).IPAddressToString
						if (($DestinationIPs | Where-Object { $_ -in $SiteIPs })) {
							$IsDestinationRegisteredSite = $true
							break
						}
					}
					if ($connInfo.ip_addresses) {
						foreach ($ip in $connInfo.ip_addresses) {
							if ($DestinationIPs -contains $ip) {
								$IsDestinationRegisteredSite = $true
								break
							}
						}
					}
				}
				if ($IsDestinationRegisteredSite) { break }
			}
		}
		Catch {
			Write-Host "Warning: Could not resolve IP/FQDN for site comparison." -ForegroundColor Yellow
		}
	}
	$IncludeExternalIDs = $IsSourceRegisteredSite -or $IsDestinationRegisteredSite
	
	$DeferredGroups = [System.Collections.Generic.List[object]]::new()

	Foreach ($domain in $DomainMap) {
		
		$DestinationGroups = ((Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $Domain.DestinationDomainID)/groups") | Where-Object { $_._system_owned -match 'False' })
		
		# In Option 1.5, we want to evaluate ALL source groups, even if they exist at destination, to check for drift.
		$SourceGroups = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$($Domain.SourceDomainID)/groups") | Where-Object { $_._system_owned -match 'False' -and $_._create_user -notmatch "system" } | Sort-Object { $_.expression.resource_type }
		if ($groupFilterOn) {
			# Selective mode: keep only the required groups, ordered so nested child groups are created before their parents
			$SourceGroups = @($SourceGroups | Where-Object { $groupFilter.Contains($_.path) } | Sort-Object { $groupOrder[$_.path] })
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] [PolicySelect] Domain '$($Domain.SourceDomainID)': $($SourceGroups.Count) required group(s) selected for copy.")
		}

		# Cycle through each group
		Foreach ($group in $SourceGroups) {
			
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Working on $($group.display_name)")
			$groupName = $group.display_name
			$groupId = $group.id
			
			# Check if group already exists at destination
			# With a prefix, only the prefixed object is ours; an unprefixed object is an unrelated pre-existing one.
			$lookupGroupId = if ($Prefix) { $prefix + $groupId } else { $groupId }
			$existingDestGroup = $DestinationGroups | Where-Object { $_.id -eq $lookupGroupId }

			if ($existingDestGroup) {
				$driftState = Test-ObjectDrift -SourceObject $group -DestinationObject $existingDestGroup -DestinationUsername $DestinationUsername
				
				$sourceModifiedStr = if ($group._last_modified_time) { (Get-Date "1970-01-01T00:00:00Z").AddMilliseconds([long]$group._last_modified_time).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") } else { "Unknown" }
				$destModifiedStr = if ($existingDestGroup._last_modified_time) { (Get-Date "1970-01-01T00:00:00Z").AddMilliseconds([long]$existingDestGroup._last_modified_time).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") } else { "Unknown" }
				$lastSyncTag = $existingDestGroup.tags | Where-Object { $_.scope -eq "Migrator-LastSync" }
				$lastSyncStr = if ($lastSyncTag) { (Get-Date "1970-01-01T00:00:00Z").AddMilliseconds([long]$lastSyncTag.tag).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") } else { "Never" }
				
				if ($driftState.DestinationDrift) {
					$warnMsg = "Drift detected for Group '$groupName' (modified at destination). (Manual Update Required)"
					Write-Host $warnMsg -ForegroundColor Yellow
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $warnMsg)
					Add-MigrationResult -ObjectType 'Group' -SourceName $groupName -DestinationName $($existingDestGroup.display_name) -Status 'Drift - Destination Modified' -Detail 'Modified manually at the destination after it was migrated.' -SourceModified $sourceModifiedStr -DestinationModified $destModifiedStr -LastSync $lastSyncStr
					
					$csvObj = [PSCustomObject]@{
						SourceName = $group.display_name
						DestinationName = $existingDestGroup.display_name
						ObjectType = "Group"
						Status = "Drift Detected (Destination Modified)"
						SourceLastModified = $sourceModifiedStr
						DestinationLastModified = $destModifiedStr
						DestinationLastSync = $lastSyncStr
						Timestamp = (Get-Date).ToString()
					}
					$exportsuceeds = $false
					Do {
						Try {
							$csvObj | Export-Csv -Path $DriftReportOutput -Append -NoTypeInformation
							$exportsuceeds = $true
						}
						Catch [System.IO.IOException] {
							Write-Host "Error! The $DriftReportOutput file is open. Please close the file. Hit enter to resume the script AFTER the file is closed." -ForegroundColor Yellow
							Read-Host 
						}
						Catch {
							Write-Host "An error occurred while attempting to write to $DriftReportOutput. Resolve this issue before continuing." -ForegroundColor Red
							Read-Host 
						}
					} Until ($exportsuceeds)
					continue
				}
				
				if (-not $driftState.SourceDrift) {
					Add-MigrationResult -ObjectType 'Group' -SourceName $groupName -DestinationName $($existingDestGroup.display_name) -Status 'Up To Date' -Detail 'Destination matches the source (no changes since last sync).' -SourceModified $sourceModifiedStr -DestinationModified $destModifiedStr -LastSync $lastSyncStr
					continue
				}
				
				if ($SyncMode -eq 'ReportOnly') {
					$msg = "Drift detected for Group '$groupName' (modified at source). (Manual Update Required)"
					Write-Host $msg -ForegroundColor Cyan
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
						Add-MigrationResult -ObjectType 'Group' -SourceName $groupName -DestinationName $($existingDestGroup.display_name) -Status 'Drift - Source Modified' -Detail ('Modified at the source since the last sync; SyncMode is ReportOnly so the destination was not updated.' + $(if ($lastSyncStr -eq 'Never') { ' This object was not created by the Migrator (no Migrator-LastSync tag).' } else { '' }) ) -SourceModified $sourceModifiedStr -DestinationModified $destModifiedStr -LastSync $lastSyncStr
					
					$csvObj = [PSCustomObject]@{
						SourceName = $group.display_name
						DestinationName = $existingDestGroup.display_name
						ObjectType = "Group"
						Status = "Drift Detected (Source Modified)"
						SourceLastModified = $sourceModifiedStr
						DestinationLastModified = $destModifiedStr
						DestinationLastSync = $lastSyncStr
						Timestamp = (Get-Date).ToString()
					}
					$exportsuceeds = $false
					Do {
						Try {
							$csvObj | Export-Csv -Path $DriftReportOutput -Append -NoTypeInformation
							$exportsuceeds = $true
						}
						Catch [System.IO.IOException] {
							Write-Host "Error! The $DriftReportOutput file is open. Please close the file. Hit enter to resume the script AFTER the file is closed." -ForegroundColor Yellow
							Read-Host 
						}
						Catch {
							Write-Host "An error occurred while attempting to write to $DriftReportOutput. Resolve this issue before continuing." -ForegroundColor Red
							Read-Host 
						}
					} Until ($exportsuceeds)
					continue
				}
				
				$msg = "Drift detected for Group '$groupName' (modified at source). Syncing changes..."
				Write-Host $msg -ForegroundColor Cyan
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
			}
			else {
				$msg = "Cloning Group '$groupName'..."
				Write-Host $msg -ForegroundColor Green
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
			}

			$tags = @()

			# True when this group must be placed at VPC level.
			# In VPC mode, all groups are placed at the VPC level.
			$isVpcGroup = ($script:DestMode -eq 'vpc')
			
			# Check for duplicates if using prefix
			If ($Prefix) {
				$groupName = $prefix + $groupName
				$groupId = $prefix + $groupId
				#$tags = New-Object System.Collections.ArrayList 
                
				If ($($DestinationGroups.id) -ccontains $($group.id) -and $($DestinationGroups.display_name) -ccontains $($group.display_name)) {
					Write-Host "Duplicate found for $($group.display_name) with ID $($group.id)" -ForegroundColor DarkGray
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Duplicate found for $($group.display_name) with ID $($group.id)")
					$temp = "" | Select-Object scope, tag
					$temp.scope = "Mig-Group"
					$temp.tag = "Duplicate"
					$tags += $temp
				}
				elseif ($($DestinationGroups.id) -ccontains $($group.id)) {
					Write-Host "Duplicate ID found for $($group.display_name) with ID $($group.id)" -ForegroundColor DarkGray
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Duplicate ID found for $($group.display_name) with ID $($group.id)")
					$temp = "" | Select-Object scope, tag
					$temp.scope = "Mig-Group"
					$temp.tag = "Duplicate-ID"
					$tags += $temp
				}
				elseif ($($DestinationGroups.display_name) -ccontains $($group.display_name)) {
					Write-Host "Duplicate Display Name found for $($group.display_name) with ID $($group.id)" -ForegroundColor DarkGray
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Duplicate Display Name found for $($group.display_name) with ID $($group.id)")
					$temp = "" | Select-Object scope, tag
					$temp.scope = "Mig-Group"
					$temp.tag = "Duplicate-Name"
					$tags += $temp
				}
                
				$temp = "" | Select-Object scope, tag
				$temp.scope = "Mig-Source"
				$temp.tag = $SourceNsxManager
				$tags += $temp

				$temp = "" | Select-Object scope, tag
				$temp.scope = "Mig-Prefix"
				$temp.tag = $prefix
				$tags += $temp
			}
			
			if ($group.tags) {
				$tags += $group.tags
			}
			
			#create expression array - Root property for dynamic expressions
			$expression = @()

			#create expressions array - Dynamic expressions
			$expressions = @()
			
			#create vmmember array to track objects (VMs, Segments, Ports, etc) that are static members of a group
			$ObjectMembers = @()
			
			#create variable to track expression count
			$i = 0
			$skipGroup = $false
			$unsupportedMemberType = $null

			Foreach ($item in $group.expression) {

				Switch ($item.resource_type) {
					"NestedExpression" {
						
						Foreach ($nestedExpression in $item.expressions) {

							Switch ($nestedExpression.resource_type) {
								
								"ConjunctionOperator" {
									$tmpCriteria = New-Object psobject -Property @{
										conjunction_operator = $nestedExpression.conjunction_operator
										resource_type        = $nestedExpression.resource_type
									}
									$expressions += $tmpCriteria
								}
								
								"Condition" {
									$resolvedNestedMemberType = $nestedExpression.member_type
									if ($isVpcGroup -and $nestedExpression.member_type) {
										if ($nestedExpression.member_type -eq "Segment") {
											$resolvedNestedMemberType = "VpcSubnet"
											$alertMsg = "Alert: Group '$($group.display_name)' uses a NestedExpression Condition member type 'Segment', which is not supported in a VPC. Automatically converting to 'VpcSubnet'."
											Write-Host $alertMsg -ForegroundColor Yellow
											Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] [ALERT] " + $alertMsg)
						Add-MigrationNote -Severity Warning -ObjectType 'Group' -Name $group.display_name -Message $alertMsg
										}
										elseif ($nestedExpression.member_type -notin @("VpcSubnet", "VpcSubnetPort", "VirtualMachine")) {
											$unsupportedMemberType = $nestedExpression.member_type
											$skipGroup = $true
										}
									}
									if (-not $skipGroup) {
										$tmpCriteria = New-Object psobject -Property @{
											member_type   = $resolvedNestedMemberType
											key           = $nestedExpression.key
											operator      = $nestedExpression.operator
											value         = $nestedExpression.value
											resource_type = $nestedExpression.resource_type
										}
										$expressions += $tmpCriteria
									}
								}
							
							
							}
							if ($skipGroup) { break }
						}
					
						if (-not $skipGroup) {
							$tmpCriteria = New-Object psobject -Property @{
								expressions   = $expressions
								resource_type = $item.resource_type
							}
						
							$expression += $tmpCriteria
							$expressions = @()
							$i++
						}
					
					}
					"ConjunctionOperator" {
						if ($IncludeExternalIDs) {
							$expCount = $group.expression.count
						}
						else {
							$expCount = ($group.expression | Where-Object { $_.resource_type -ne "ExternalIDExpression" }).count
						}
						
						if (($($expression[($i - 1)].resource_type) -ne "ConjunctionOperator") -and ($i -ne 0) -and ($($i + 1) -ne $expCount)) {
							$tmpCriteria = New-Object psobject -Property @{
								conjunction_operator = $item.conjunction_operator
								resource_type        = $item.resource_type
							}
							
							$expression += $tmpCriteria
							$i++
						}
						Else {
							$msg = "Skipping a Conjuction Operator `"$($item.conjunction_operator)`" because it was either at the beginning, end, or immediately following another conjuction operator. This is likely because this group contains static membership along with another type of criteria, which resulted in an extra unnecessary operator. "
							Write-Host
							Write-Host $msg -ForegroundColor DarkYellow
							Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
						}
						
					}
					"Condition" {
						$resolvedMemberType = $item.member_type
						if ($isVpcGroup -and $item.member_type) {
							if ($item.member_type -eq "Segment") {
								$resolvedMemberType = "VpcSubnet"
								$alertMsg = "Alert: Group '$($group.display_name)' uses Condition member type 'Segment', which is not supported in a VPC. Automatically converting to 'VpcSubnet'."
								Write-Host $alertMsg -ForegroundColor Yellow
								Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] [ALERT] " + $alertMsg)
						Add-MigrationNote -Severity Warning -ObjectType 'Group' -Name $group.display_name -Message $alertMsg
							}
							elseif ($item.member_type -notin @("VpcSubnet", "VpcSubnetPort", "VirtualMachine")) {
								$unsupportedMemberType = $item.member_type
								$skipGroup = $true
							}
						}
						if (-not $skipGroup) {
							$tmpCriteria = New-Object psobject -Property @{
								member_type   = $resolvedMemberType
								key           = $item.key
								operator      = $item.operator
								value         = $item.value
								resource_type = $item.resource_type
							}
							$expression += $tmpCriteria
							$i++
						}
					}
					"IPAddressExpression" {
						$tmpCriteria = New-Object psobject -Property @{
							ip_addresses  = $item.ip_addresses
							resource_type = $item.resource_type
						}
						$expression += $tmpCriteria
						$i++
					}
					"ExternalIDExpression" {
						# VPC mode: validate and potentially convert member type before processing
						$resolvedExprMemberType = $item.member_type
						if ($isVpcGroup -and $item.member_type) {
							if ($item.member_type -eq "Segment") {
								$resolvedExprMemberType = "VpcSubnet"
								$alertMsg = "Alert: Group '$($group.display_name)' has an ExternalIDExpression with member type 'Segment', which is not supported in a VPC. Automatically converting to 'VpcSubnet'."
								Write-Host $alertMsg -ForegroundColor Yellow
								Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] [ALERT] " + $alertMsg)
						Add-MigrationNote -Severity Warning -ObjectType 'Group' -Name $group.display_name -Message $alertMsg
							}
							elseif ($item.member_type -notin @("VpcSubnet", "VpcSubnetPort", "VirtualMachine")) {
								$unsupportedMemberType = $item.member_type
								$skipGroup = $true
							}
						}
						if (-not $skipGroup) {
							if ($IncludeExternalIDs) {
								$tmpCriteria = New-Object psobject -Property @{
									member_type   = $resolvedExprMemberType
									resource_type = $item.resource_type
									external_ids  = $item.external_ids
								}
								$expression += $tmpCriteria
								$i++
							}
						
							$globalgrpvms = @()
							$exportsuceeds = $false
							if ($SourceGlobal) {
								$epplist = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/realized-state/realized-entities?intent_path=$($group.path)").enforcement_point_path
								Foreach ($epp in $epplist) {
									$globalgrpvms += (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$($Domain.SourceDomainID)/groups/$($group.id)/members/virtual-machines?enforcement_point_path=$epp")
								}
							} 
							Foreach ($object in $item.external_ids) {
								$foundObject = $null
								if ($SourceGlobal) {
									$foundObject = $globalgrpvms | Where-Object { $_.id -eq $object }
								}
								else {
									if ($item.member_type -eq "VirtualNetworkInterface") {
										if ($IsSourceRegisteredSite -eq $false) {
											$msg = "Warning! The group $($group.display_name) has a Virtual Machine NIC as a static member. This script does not fully support re-applying NIC members at the destination, only VM objects."
											Write-Host
											Write-Host $msg -ForegroundColor Red
											Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
											start-sleep -seconds 1
										}
										$foundObject = $SourceVIFs | Where-Object { $_.external_id -eq $object }
									}
									if ($item.member_type -eq "VirtualMachine") {
										$foundObject = $SourceVMs | Where-Object { $_.external_id -eq $object }
									}
								}
								if (!($foundObject)) {
									$foundObject = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/search/query?query=external_id:$object") 
								}
								$tmpCriteria = New-Object psobject -Property @{
									member_type  = $resolvedExprMemberType
									display_name = $foundObject.display_name
									ID           = $object
									groupname    = $group.display_name
									groupid      = $group.id
									domain       = $domain.SourceDomainID
								}
								$AllObjectMembers += $tmpCriteria
								$ObjectMembers += $tmpCriteria
							}
							Do {
								Try {
									$ObjectMembers | Export-CSV $GrpMemberOutput -Append
									$exportsuceeds = $true
								}
								Catch [System.IO.IOException] {
									Write-Host "Error! The $GrpMemberOutput file is open. Please close the file. Hit enter to resume the script AFTER the file is closed." -ForegroundColor Yellow
									Read-Host 
								}
								Catch {
									Write-Host "An error occurred while attempting to write to $GrpMemberOutput. Resolve this issue before continuing." -ForegroundColor Red
									Read-Host 
								}
							} Until ($exportsuceeds)
						}
					}
					"PathExpression" {
						$workingpaths = $null
						if ($isVpcGroup) {
							# Rewrite group references to VPC-level paths; convert segment paths to VPC subnet paths using the same ID.
							$workingpaths = @($item.paths | ForEach-Object {
									if ($_ -match '/groups/') {
										$gid = ($_ -split '/groups/')[-1]
										"/$script:DestVpcBase/groups/$prefix$gid"
									}
									elseif ($_ -match '/segments/') {
										$segmentId = ($_ -split '/segments/')[-1]
										$vpcSubnetPath = "/$script:DestVpcBase/subnets/$segmentId"
										$alertMsg = "Alert: Group '$($group.display_name)' - PathExpression segment path '$_' does not exist in a VPC. Automatically remapping to VPC subnet path '$vpcSubnetPath'."
										Write-Host $alertMsg -ForegroundColor Yellow
										Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] [ALERT] " + $alertMsg)
						Add-MigrationNote -Severity Warning -ObjectType 'Group' -Name $group.display_name -Message $alertMsg
										$vpcSubnetPath
									}
									else { $_ }
								} | Where-Object { $null -ne $_ })
						}
						elseif ($prefix) {
							$workingpaths = ($item.paths) -replace ("/.*infra/domains/$($Domain.SourceDomainID)/groups/", "/$dstinfrapath/domains/$($Domain.DestinationDomainID)/groups/$prefix") -replace ("/.*infra/segments/", "/$dstinfrapath/segments/")
						}
						else {
							$workingpaths = ($item.paths) -replace ("/.*infra/domains/$($Domain.SourceDomainID)/", "/$dstinfrapath/domains/$($Domain.DestinationDomainID)/") -replace ("/.*infra/segments/", "/$dstinfrapath/segments/")
						}
						
						$tmpCriteria = New-Object psobject -Property @{
							paths         = $workingpaths
							resource_type = $item.resource_type
						}
						$expression += $tmpCriteria
						$i++
						
					}
					"IdentityGroupExpression" {
						if ($item.description) {
							$desc = $item.description
						}
						else {
							$desc = ""
						}
						$tmpCriteria = New-Object psobject -Property @{
							description     = $desc
							display_name    = $item.display_name
							identity_groups = $item.identity_groups
							resource_type   = $item.resource_type
						}
						$expression += $tmpCriteria
						$i++
						
					}
					"MACAddressExpression" {
						if ($item.description) {
							$desc = $item.description
						}
						else {
							$desc = ""
						}
						$tmpCriteria = New-Object psobject -Property @{
							description   = $desc
							display_name  = $item.display_name
							mac_addresses = $item.mac_addresses
							resource_type = $item.resource_type
						}
						$expression += $tmpCriteria
						$i++
					}
					"GroupScopeExpression" {
						if ($item.description) {
							$desc = $item.description
						}
						else {
							$desc = ""
						}
						$tmpCriteria = New-Object psobject -Property @{
							description   = $desc
							display_name  = $item.display_name
							resource_type = $item.resource_type
							scope_path    = $item.scope_path
							scope_type    = $item.scope_type
						}
						$expression += $tmpCriteria
						$i++
					}
				
				}
				if ($skipGroup) { break }
			}
			if ($skipGroup) {
				$errMsg = "Error: Group '$($group.display_name)' could not be copied because member type '$unsupportedMemberType' is not supported in a VPC Security Group. Supported member types are: VpcSubnet, VpcSubnetPort, VirtualMachine. This group will not be copied."
				Write-Host $errMsg -ForegroundColor Red
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] [ERROR] " + $errMsg)
				Add-MigrationResult -ObjectType 'Group' -SourceName $group.display_name -DestinationName ($prefix + $group.display_name) -Status 'Skipped' -Detail $errMsg
				continue
			}
			if ($group.description -ne $null) {
				$description = $group.description
			}
			else {
				$description = ""
			}

			# Merge logic for AutoUpdate mode
			if ($existingDestGroup -and $SyncMode -eq 'AutoUpdate') {
				# Extract static members from existing destination group
				$destIpExpressions = $existingDestGroup.expression | Where-Object { $_.resource_type -eq "IPAddressExpression" }
				$destExtIdExpressions = $existingDestGroup.expression | Where-Object { $_.resource_type -eq "ExternalIDExpression" }

				# Remove existing IP/ExtID expressions from the new expression array
				$expression = $expression | Where-Object { $_.resource_type -ne "IPAddressExpression" -and $_.resource_type -ne "ExternalIDExpression" }

				# Clean up any trailing or duplicate ConjunctionOperators
				if ($expression) {
					$cleanExpression = @()
					$lastType = $null
					foreach ($exp in $expression) {
						# Avoid consecutive operators
						if ($exp.resource_type -eq "ConjunctionOperator" -and $lastType -eq "ConjunctionOperator") {
							continue
						}
						# Avoid starting with an operator
						if ($exp.resource_type -eq "ConjunctionOperator" -and $cleanExpression.Count -eq 0) {
							continue
						}
						$cleanExpression += $exp
						$lastType = $exp.resource_type
					}
					
					# Remove trailing operator if it exists
					if ($cleanExpression.Count -gt 0 -and $cleanExpression[-1].resource_type -eq "ConjunctionOperator") {
						$cleanExpression = $cleanExpression[0..($cleanExpression.Count - 2)]
					}
					
					$expression = @($cleanExpression)
				}
				
				# Merge IP Addresses
				$sourceIpExp = $group.expression | Where-Object { $_.resource_type -eq "IPAddressExpression" }
				if ($destIpExpressions -or $sourceIpExp) {
					$mergedIps = @()
					if ($sourceIpExp) { $mergedIps += $sourceIpExp.ip_addresses }
					if ($destIpExpressions) {
						foreach ($exp in $destIpExpressions) { $mergedIps += $exp.ip_addresses }
					}
					$mergedIps = $mergedIps | Select-Object -Unique
					
					if ($mergedIps.Count -gt 0) {
						if ($expression.Count -gt 0) {
							$expression += New-Object psobject -Property @{ conjunction_operator = "OR"; resource_type = "ConjunctionOperator" }
						}
						$expression += New-Object psobject -Property @{
							ip_addresses  = [array]@($mergedIps)
							resource_type = "IPAddressExpression"
						}
					}
				}
				
				# Merge External IDs
				$sourceExtIdExp = $group.expression | Where-Object { $_.resource_type -eq "ExternalIDExpression" }
				$allExtIdExps = @()
				if ($sourceExtIdExp) { $allExtIdExps += $sourceExtIdExp }
				if ($destExtIdExpressions) { $allExtIdExps += $destExtIdExpressions }
				
				if ($allExtIdExps.Count -gt 0) {
					$groupedExtIds = $allExtIdExps | Group-Object -Property member_type
					foreach ($grp in $groupedExtIds) {
						$mergedExtIds = @()
						foreach ($exp in $grp.Group) { $mergedExtIds += $exp.external_ids }
						$mergedExtIds = $mergedExtIds | Select-Object -Unique
						
						if ($mergedExtIds.Count -gt 0) {
							if ($expression.Count -gt 0) {
								$expression += New-Object psobject -Property @{ conjunction_operator = "OR"; resource_type = "ConjunctionOperator" }
							}
							$expression += New-Object psobject -Property @{
								external_ids  = [array]@($mergedExtIds)
								resource_type = "ExternalIDExpression"
								member_type   = $grp.Name
							}
						}
					}
				}
			}
			
			# Add Migrator-LastSync tag
			$syncTag = New-Object psobject -Property @{
				scope = "Migrator-LastSync"
				tag = $group._last_modified_time.ToString()
			}
			# Remove any existing Migrator-LastSync tags before adding the new one
			$tags = @($tags | Where-Object { $_.scope -ne "Migrator-LastSync" })
			$tags += $syncTag

			$secGroupPush = New-Object psobject -Property @{
				resource_type = $group.resource_type
				display_name  = $groupName
				description   = $description
				expression    = [array]@($expression)
				tags          = $tags  
			}
			$json = $secGroupPush | ConvertTo-Json -Depth 5

			# Determine whether this individual group is placed at VPC level.
			# In VPC mode, all groups are placed at the VPC level.
			$placeAtVpc = ($script:DestMode -eq 'vpc')

			if ($placeAtVpc) {
				$uri = "/$dstapipath/api/v1/$script:DestVpcBase/groups/$groupId"
			}
			else {
				$uri = "/$dstapipath/api/v1/$(Get-DstScopeBase $Domain.DestinationDomainID)/groups/$groupId"
			}

			# Use -PassThruError so API rejections (e.g. unsupported member type, missing child group) are caught here
			# instead of displaying raw JSON error output on the console.
			$patchResult = Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri $uri -Body $json -PassThruError
			
			if ($patchResult -and $patchResult.IsError) {
				$rawErrMsg = $patchResult.error_message
				if ($rawErrMsg -match 'Invalid member type (\S+) provided') {
					$extractedType = $Matches[1]
					$friendlyMsg = "Error: Group '$($group.display_name)' could not be copied. Member type '$extractedType' is not supported in a VPC Security Group. This group will not be copied."
					Write-Host $friendlyMsg -ForegroundColor Red
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] [ERROR] " + $friendlyMsg)
						Add-MigrationResult -ObjectType 'Group' -SourceName $group.display_name -DestinationName $groupName -Status 'Failed' -Detail $friendlyMsg -Duplicate (Get-DuplicateTag $tags)
				}
				else {
					$deferMsg = "  -> Deferred: Group '$($group.display_name)' failed to copy (likely due to missing child groups). Will retry. Error: $rawErrMsg"
					Write-Host $deferMsg -ForegroundColor DarkYellow
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $deferMsg)
					$DeferredGroups.Add([PSCustomObject]@{
						Group = $group
						Uri = $uri
						Json = $json
						Existing = [bool]$existingDestGroup
						Dup = (Get-DuplicateTag $tags)
						DestName = $groupName
						LastError = $rawErrMsg
					})
				}
			} else {
				Add-MigrationResult -ObjectType 'Group' -SourceName $group.display_name -DestinationName $groupName -Status $(if ($existingDestGroup) { 'Updated' } else { 'Created' }) -Duplicate (Get-DuplicateTag $tags)
			}
		}
	}

	# Retry loop for deferred groups
	if ($DeferredGroups.Count -gt 0) {
		$retryPass = 1
		$maxRetryPasses = 5
		while ($DeferredGroups.Count -gt 0 -and $retryPass -le $maxRetryPasses) {
			$retryMsg = "Retrying $($DeferredGroups.Count) deferred group(s) - pass $retryPass of $maxRetryPasses..."
			Write-Host $retryMsg -ForegroundColor Cyan
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $retryMsg)

			$stillDeferred = [System.Collections.Generic.List[object]]::new()
			$DeferredGroups | ForEach-Object {
				$deferredItem = $_
				$msg = "Retrying Group: $($deferredItem.Group.display_name)"
				Write-Host $msg -ForegroundColor Yellow
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
				
				$patchResult = Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri $deferredItem.Uri -Body $deferredItem.Json -PassThruError
				
				if ($patchResult -and $patchResult.IsError) {
					$stillMsg = "  -> Still deferred: '$($deferredItem.Group.display_name)'. Error: $($patchResult.error_message)"
					Write-Host $stillMsg -ForegroundColor DarkYellow
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $stillMsg)
					$deferredItem.LastError = $patchResult.error_message
					$stillDeferred.Add($deferredItem)
				} else {
					Add-MigrationResult -ObjectType 'Group' -SourceName $deferredItem.Group.display_name -DestinationName $deferredItem.DestName -Status $(if ($deferredItem.Existing) { 'Updated' } else { 'Created' }) -Duplicate $deferredItem.Dup -Detail 'Created on retry after a dependency (e.g. a nested child group) became available.'
				}
			}
			$DeferredGroups = $stillDeferred
			$retryPass++
		}
		
		if ($DeferredGroups.Count -gt 0) {
			$failMsg = "WARNING: $($DeferredGroups.Count) group(s) could not be copied after $maxRetryPasses retry pass(es):"
			Write-Host $failMsg -ForegroundColor Red
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $failMsg)
			$DeferredGroups | ForEach-Object {
				Add-MigrationResult -ObjectType 'Group' -SourceName $_.Group.display_name -DestinationName $_.DestName -Status 'Failed' -Duplicate $_.Dup -Detail ("Not created after $maxRetryPasses retry pass(es). Last error: $($_.LastError)")
				$itemMsg = "  - Group: $($_.Group.display_name)"
				Write-Host $itemMsg -ForegroundColor Red
				Add-Content -Path $LogFileOutput -Value $itemMsg
			}
		}
	}

	# If there were any groups with static members then print them to screen and create a log entry
	if ($AllObjectMembers) {
		$msg = "One or more groups contains the following VM/vNIC members. This list has been exported to $GrpMemberOutput. "
		if ($IsSourceRegisteredSite) {
			$msg += "Confirm these members were added successfully: "
		}
		else {
			$msg += "Add these members after migrating: "
		}
		Write-Host $msg -ForegroundColor Yellow
		write-output $AllObjectMembers | Select-Object display_name, groupname, member_type, domain | Format-Table
		Write-Host
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		Add-Content -Path $LogFileOutput -Value $AllObjectMembers
		foreach ($grpWithMembers in ($AllObjectMembers | Group-Object groupname)) {
			$memberTypes = (($grpWithMembers.Group.member_type) | Select-Object -Unique) -join ', '
			$memberAction = if ($IsSourceRegisteredSite) { 'Confirm these members were added at the destination.' } else { 'Apply these members after migrating (menu option 14).' }
			Add-MigrationNote -Severity Warning -ObjectType 'Group' -Name $grpWithMembers.Name -Message "Group has $($grpWithMembers.Count) static member(s) of type $memberTypes. $memberAction Members are listed in $GrpMemberOutput."
		}
	}

	$SourceGroups = @()
	$DestinationGroups = @()
	Foreach ($domain in $DomainMap) {
	
		# Collect the latest Group data after all copy operations are complete

		$DestinationGroups += ((Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $Domain.DestinationDomainID)/groups") | Where-Object { $_._system_owned -match 'False' })
		$SourceGroups += (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$($Domain.SourceDomainID)/groups") | Where-Object { $_._system_owned -match 'False' -and $_._create_user -notmatch "system" -and $DestinationGroups.id -cnotcontains ($prefix + $_.id) -and (-not $groupFilterOn -or $groupFilter.Contains($_.path)) } | Sort-Object { $_.expression.resource_type } | Select-Object display_name
            
	}
	# If any Groups remain that have not been successfully copied then print them to screen and create a log entry
	If ($SourceGroups) {
		$msg = "In summary, the following Groups could not been copied:"
		Write-Host $msg -ForegroundColor Yellow
		Write-Host
		$SourceGroups.display_name
		Write-Host
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		Add-Content -Path $LogFileOutput -Value $SourceGroups.display_name
	}
	
	Write-Host "Copying Groups Completed..." -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Copying Groups Completed...")
}

# Delete Copied Resources

Function Invoke-DeleteCopiedResources {
	param (
		[string]$ResourceType
	)
	
	Write-Host "Deleting copied resources of type $ResourceType..." -ForegroundColor Green
	
	$DeleteOrder = "SecurityPolicy", "PolicyContextProfile", "Service", "Group"
	
	# Perform a query to check for the specified resource type (or * as a wildcard) that was created by the user defined in $DeleteUser
	
	$CopiedResources = (Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/search/query?query=resource_type:$ResourceType AND _create_user:$DeleteUser") | Where-Object { $_.resource_type -eq "Group" -or $_.resource_type -eq "Service" -or $_.resource_type -eq "PolicyContextProfile" -or $_.resource_type -eq "SecurityPolicy" } | Sort-Object { $DeleteOrder.IndexOf($_.resource_type) }
	if ($prefix) {
		$CopiedResources = $CopiedResources | Where-Object { $_.display_name.StartsWith($prefix) }
	}
	# Filter search results to only the configured destination scope
	if ($script:DestMode -eq 'vpc' -or $script:DestMode -eq 'project') {
		$CopiedResources = $CopiedResources | Where-Object { $_.path -like "*orgs/$DestinationOrg/projects/$DestinationProject/*" }
	}
	else {
		$CopiedResources = $CopiedResources | Where-Object { $_.path -notlike "*/orgs/*" }
	}
	if ($CopiedResources) {
		Write-Output ($CopiedResources | Select-Object display_name, resource_type) | Format-Table
		Write-Host "WARNING! You are about to delete all of the objects listed above created by $DeleteUser. Type DELETE to proceed with deletion." -ForegroundColor Red
		Write-Host
		$response = Read-Host "Enter your response"
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "User response to deletion of the list of objects below = " + $response)
		Add-Content -Path $LogFileOutput -Value ($CopiedResources | Select-Object display_name, resource_type) | Format-Table
		Write-Host
		
		# If user responded with DELETE, then cycle through all applicable objects and delete them
		if ($response -match "DELETE") {

			# Deletes a batch of copied resources. Resources that fail with NSX error 500030 (referenced by
			# another object) are collected and retried after the main pass, once their parent objects are gone.
			function Remove-CopiedResourceBatch {
				param([object[]]$Items)

				$DeferredResources = [System.Collections.Generic.List[object]]::new()

				$Items | ForEach-Object {
					$msg = "Deleting $($_.resource_type): $($_.display_name)"
					Write-Host $msg -ForegroundColor Yellow
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
					$deleteResult = Invoke-NSXRequest -Method 'DELETE' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri ("/$dstapipath/api/v1" + ($_.path -replace "/.*infra/", "/$dstinfrapath/")) -PassThruError
					if ($deleteResult -and $deleteResult.IsError -eq $true -and $deleteResult.error_code -eq 500030) {
						$deferMsg = "  -> Deferred: '$($_.display_name)' is referenced by another object and will be retried after remaining deletions complete."
						Write-Host $deferMsg -ForegroundColor DarkYellow
						Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $deferMsg)
						$DeferredResources.Add($_)
					}
				}

				# Retry loop: each pass may free up dependencies so the next pass can succeed.
				if ($DeferredResources.Count -gt 0) {
					$retryPass = 1
					$maxRetryPasses = 5
					while ($DeferredResources.Count -gt 0 -and $retryPass -le $maxRetryPasses) {
						$retryMsg = "Retrying $($DeferredResources.Count) deferred deletion(s) - pass $retryPass of $maxRetryPasses..."
						Write-Host $retryMsg -ForegroundColor Cyan
						Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $retryMsg)

						$stillDeferred = [System.Collections.Generic.List[object]]::new()
						$DeferredResources | ForEach-Object {
							$msg = "Retrying deletion of $($_.resource_type): $($_.display_name)"
							Write-Host $msg -ForegroundColor Yellow
							Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
							$deleteResult = Invoke-NSXRequest -Method 'DELETE' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri ("/$dstapipath/api/v1" + ($_.path -replace "/.*infra/", "/$dstinfrapath/")) -PassThruError
							if ($deleteResult -and $deleteResult.IsError -eq $true -and $deleteResult.error_code -eq 500030) {
								$stillMsg = "  -> Still deferred: '$($_.display_name)'"
								Write-Host $stillMsg -ForegroundColor DarkYellow
								Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $stillMsg)
								$stillDeferred.Add($_)
							}
						}
						$DeferredResources = $stillDeferred
						$retryPass++
					}

					if ($DeferredResources.Count -gt 0) {
						$failMsg = "WARNING: $($DeferredResources.Count) resource(s) could not be deleted after $maxRetryPasses retry pass(es) because they are still referenced by other objects not managed by this tool:"
						Write-Host $failMsg -ForegroundColor Red
						Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $failMsg)
						$DeferredResources | ForEach-Object {
							$itemMsg = "  - $($_.resource_type): $($_.display_name) [$($_.path)]"
							Write-Host $itemMsg -ForegroundColor Red
							Add-Content -Path $LogFileOutput -Value $itemMsg
						}
					}
				}
			}

			# Security Policies go first: in VPC mode their rules reference services / context profiles that are
			# members of the Resource Share, and NSX will not let the share be removed while they are in use.
			$PolicyResources = @($CopiedResources | Where-Object { $_.resource_type -eq 'SecurityPolicy' })
			$OtherResources = @($CopiedResources | Where-Object { $_.resource_type -ne 'SecurityPolicy' })

			if ($PolicyResources.Count -gt 0) {
				Remove-CopiedResourceBatch -Items $PolicyResources
			}

			# In VPC mode, Services and Context Profiles are members of the migrator's Resource Share, which blocks
			# their deletion (NSX error 500030). The share has to be removed before they can be deleted.
			# Groups live in the VPC and are not part of the share, so they are never blocked by it.
			$SharedMemberResources = @($OtherResources | Where-Object { $_.resource_type -eq 'Service' -or $_.resource_type -eq 'PolicyContextProfile' })
			if ($SharedMemberResources.Count -gt 0 -and $script:DestMode -eq 'vpc') {
				$shareUri = "/$dstapipath/api/v1/$dstinfrapath/shares/$($script:ShareName)"
				$shareCheck = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri $shareUri -PassThruError
				if ($shareCheck -and -not $shareCheck.IsError) {
					Write-Host
					Write-Host "The Resource Share '$($script:ShareName)' exists in project '$DestinationProject'." -ForegroundColor Magenta
					Write-Host "It must be deleted before Services and Context Profiles can be deleted." -ForegroundColor Magenta
					$shareResponse = Read-Host "Delete the Resource Share '$($script:ShareName)' now? (Y/N)"
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "User response to deleting Resource Share '$($script:ShareName)' = " + $shareResponse)
					Write-Host
					$shareDeleted = $false
					if ($shareResponse -match '^(y|yes)$') {
						$msg = "Deleting Resource Share '$($script:ShareName)'"
						Write-Host $msg -ForegroundColor Yellow
						Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
						# The share cannot be deleted while its 'resources' child exists, so remove the child first.
						$childResult = Invoke-NSXRequest -Method 'DELETE' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "$shareUri/resources/$($script:ShareName)" -PassThruError
						$childBlocked = $childResult -and $childResult.IsError -and $childResult.error_code -ne 600
						if ($childBlocked) {
							Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Resource Share child delete returned: $($childResult.error_message)")
						}
						else {
							$shareDelResult = Invoke-NSXRequest -Method 'DELETE' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri $shareUri -PassThruError
							if ($shareDelResult -and $shareDelResult.IsError) {
								$childResult = $shareDelResult
								$childBlocked = $true
								Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Resource Share delete returned: $($shareDelResult.error_message)")
							}
							else {
								$shareDeleted = $true
							}
						}
						if ($childBlocked) {
							# The NSX message lists every referencing rule and can be very long; show the policies only.
							$refPolicies = @([regex]::Matches([string]$childResult.error_message, '/security-policies/([^/\],]+)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
							$msg = "Failed to delete Resource Share '$($script:ShareName)'."
							if ($refPolicies.Count -gt 0) {
								$msg += " Its services / context profiles are still used by rules in $($refPolicies.Count) Security Polic$(if ($refPolicies.Count -eq 1) { 'y' } else { 'ies' }) that were not deleted by this operation (for example they were not created by '$DeleteUser'): $($refPolicies -join ', '). Remove or edit those rules, then try again."
							}
							else {
								$msg += " $($childResult.error_message)"
							}
							Write-Host $msg -ForegroundColor Red
							Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
						}
					}
					if (-not $shareDeleted) {
						$msg = "Resource Share was not deleted. Services and Context Profiles were skipped."
						Write-Host $msg -ForegroundColor Yellow
						Write-Host
						Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
						$OtherResources = @($OtherResources | Where-Object { $_.resource_type -ne 'Service' -and $_.resource_type -ne 'PolicyContextProfile' })
					}
				}
			}

			if ($OtherResources.Count -gt 0) {
				Remove-CopiedResourceBatch -Items $OtherResources
			}
		}
		Else {
			$msg = "Delete operation has been cancelled."
			Write-Host $msg -ForegroundColor Yellow
			Write-Host
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		} 
	}
 else {
		$msg = "No objects found for deletion."
		Write-Host $msg -ForegroundColor Yellow
		Write-Host
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
	}
}

# Enable all migrated rules

Function Invoke-EnableMigratedRules {

	Write-Host "Enabling rules of copied Security Policies..." -ForegroundColor Green
	Write-Host

	# Locate copied Security Policies using the same criteria as Invoke-DeleteCopiedResources
	$CopiedPolicies = (Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/search/query?query=resource_type:SecurityPolicy AND _create_user:$DeleteUser") | Where-Object { $_.resource_type -eq "SecurityPolicy" }
	if ($prefix) {
		$CopiedPolicies = $CopiedPolicies | Where-Object { $_.display_name.StartsWith($prefix) }
	}
	if ($script:DestMode -eq 'vpc' -or $script:DestMode -eq 'project') {
		$CopiedPolicies = $CopiedPolicies | Where-Object { $_.path -like "*orgs/$DestinationOrg/projects/$DestinationProject/*" }
	}
	else {
		$CopiedPolicies = $CopiedPolicies | Where-Object { $_.path -notlike "*/orgs/*" }
	}

	if (-not $CopiedPolicies) {
		$msg = "No copied Security Policies found."
		Write-Host $msg -ForegroundColor Yellow
		Write-Host
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		return
	}

	# Gather the disabled rules belonging to each copied policy
	$DisabledRules = @()
	foreach ($policy in $CopiedPolicies) {
		$policyPath = $policy.path -replace "/.*infra/", "/$dstinfrapath/"
		$rules = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1$policyPath/rules"
		foreach ($rule in @($rules)) {
			if ($rule.disabled -eq $true) {
				$DisabledRules += [pscustomobject]@{ Policy = $policy.display_name; Rule = $rule.display_name; Action = $rule.action; Path = "/$dstapipath/api/v1$policyPath/rules/$($rule.id)" }
			}
		}
	}

	if (-not $DisabledRules) {
		$msg = "All rules in copied Security Policies are already enabled."
		Write-Host $msg -ForegroundColor Yellow
		Write-Host
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		return
	}

	Write-Output ($DisabledRules | Select-Object Policy, Rule) | Format-Table
	$response = Read-Host "$($DisabledRules.Count) disabled rule(s) listed above will be enabled. Type ENABLE to proceed"
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "User response to enabling $($DisabledRules.Count) rule(s) = " + $response)
	Write-Host
	if ($response -cne "ENABLE") {
		$msg = "Enable operation has been cancelled."
		Write-Host $msg -ForegroundColor Yellow
		Write-Host
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		return
	}

	foreach ($r in $DisabledRules) {
		# The NSX Policy API validates a rule PATCH as a rule object; 'action' is mandatory even
		# when only changing 'disabled'. Resend the rule's existing action (error 500066 otherwise).
		$body = @{ disabled = $false; action = $r.Action } | ConvertTo-Json
		$msg = "Enabling rule '$($r.Rule)' in policy '$($r.Policy)'"
		Write-Host $msg -ForegroundColor Yellow
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri $r.Path -Body $body
		if ($script:LastRequestFailed) {
			Add-MigrationResult -ObjectType 'Rule Enablement' -SourceName "$($r.Policy) | $($r.Rule)" -DestinationName "$($r.Policy) | $($r.Rule)" -Status 'Failed' -Detail "$script:LastRequestError"
		}
		else {
			Add-MigrationResult -ObjectType 'Rule Enablement' -SourceName "$($r.Policy) | $($r.Rule)" -DestinationName "$($r.Policy) | $($r.Rule)" -Status 'Enabled' -Detail "Rule enabled (action: $($r.Action))."
		}
	}

	Write-Host "Enabling Rules Completed..." -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Enabling Rules Completed...")
}

# ---------------------------------------------------------------------------
# Post-migration tag cleanup
# ---------------------------------------------------------------------------

# Tag scopes the Migrator stamps on destination objects:
#   Migrator-LastSync                   - every migrated object (drift tracking)
#   Mig-Source / Mig-Prefix             - added when a Prefix is used
#   Mig-Group / Mig-Service / Mig-Profile - Duplicate / Duplicate-ID / Duplicate-Name markers (Prefix only)
$script:MigratorTagScopes = @('Migrator-LastSync', 'Mig-Source', 'Mig-Prefix', 'Mig-Group', 'Mig-Service', 'Mig-Profile')

# Read-only / system-managed fields common to NSX Policy objects. These are stripped at every level of
# the object (including nested expressions and service entries) before it is sent back in a PATCH.
# Any property whose name starts with '_' (_revision, _create_time, _links, ...) is also stripped.
$script:NsxReadOnlyFields = @('path', 'parent_path', 'relative_path', 'remote_path', 'realization_id', 'unique_id', 'marked_for_delete', 'overridden', 'owner_id', 'origin_site_id')

# Return a copy of an NSX object (as returned by Invoke-RestMethod) with all read-only fields removed.
# $ExtraFields are removed from the top level only (type-specific read-only fields or child collections
# that must not be re-sent). Arrays are always preserved as arrays, including single-element and empty ones.
Function Remove-NsxReadOnlyFields {
	param (
		$InputObject,
		[string[]]$ExtraFields = @()
	)
	if ($InputObject -is [System.Management.Automation.PSCustomObject]) {
		$clean = [ordered]@{}
		foreach ($prop in $InputObject.PSObject.Properties) {
			if ($prop.Name.StartsWith('_') -or $prop.Name -in $script:NsxReadOnlyFields -or $prop.Name -in $ExtraFields) { continue }
			$clean[$prop.Name] = Remove-NsxReadOnlyFields -InputObject $prop.Value
		}
		return $clean
	}
	if ($InputObject -is [System.Collections.IList]) {
		$items = [System.Collections.Generic.List[object]]::new()
		foreach ($item in $InputObject) { $items.Add((Remove-NsxReadOnlyFields -InputObject $item)) }
		return , $items.ToArray()
	}
	return $InputObject
}

# Remove the Migrator tags (see $script:MigratorTagScopes) from every Group, Service, Context Profile and
# Security Policy in the current destination scope. Each object is re-read, stripped of its read-only fields
# and PATCHed back with only its tag list changed, so no other configuration is modified. Security Policy
# rules are not included in the PATCH and are left untouched.
Function Invoke-CleanupMigrationTags {

	Write-Host "Cleaning up Migrator tags on destination objects..." -ForegroundColor Green
	Write-Host

	# Collections to scan in the current destination scope. Groups and Security Policies are domain (or VPC)
	# scoped; Services and Context Profiles live at the infra / project level.
	$collections = [System.Collections.Generic.List[object]]::new()
	$seenUris = [System.Collections.Generic.HashSet[string]]::new()
	$dstDomainIds = @($DomainMap | ForEach-Object { $_.DestinationDomainID } | Where-Object { $_ } | Select-Object -Unique)
	foreach ($dstDomainId in $dstDomainIds) {
		$uri = "/$dstapipath/api/v1/$(Get-DstScopeBase $dstDomainId)/groups"
		if ($seenUris.Add($uri)) { $collections.Add([PSCustomObject]@{ Type = 'Group'; Uri = $uri; Extra = @('reference', 'state') }) }
	}
	$uri = "/$dstapipath/api/v1/$dstinfrapath/services"
	if ($seenUris.Add($uri)) { $collections.Add([PSCustomObject]@{ Type = 'Service'; Uri = $uri; Extra = @('is_default') }) }
	$uri = "/$dstapipath/api/v1/$dstinfrapath/context-profiles"
	if ($seenUris.Add($uri)) { $collections.Add([PSCustomObject]@{ Type = 'Context Profile'; Uri = $uri; Extra = @() }) }
	foreach ($dstDomainId in $dstDomainIds) {
		$uri = "/$dstapipath/api/v1/$(Get-DstScopeBase $dstDomainId -ObjectType 'securitypolicy')/security-policies"
		# 'rules' / 'children' are excluded so the PATCH never touches the policy's rules.
		if ($seenUris.Add($uri)) { $collections.Add([PSCustomObject]@{ Type = 'Security Policy'; Uri = $uri; Extra = @('rules', 'children', 'is_default', 'internal_sequence_number', 'lock_modified_by', 'lock_modified_time', 'rule_count', 'default_rule_id') }) }
	}

	# Find every object carrying at least one Migrator tag
	$targets = [System.Collections.Generic.List[object]]::new()
	foreach ($c in $collections) {
		$objects = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri $c.Uri
		foreach ($obj in @($objects)) {
			if (-not $obj -or -not $obj.path) { continue }
			if ($obj._system_owned -eq $true) { continue }
			# Objects pushed down from a Global Manager are owned by the GM and cannot be edited on a Local Manager
			if (-not $DestinationGlobal -and $obj.path -like '/global-infra/*') { continue }
			$migTags = @($obj.tags | Where-Object { $_.scope -in $script:MigratorTagScopes })
			if ($migTags.Count -eq 0) { continue }
			$targets.Add([PSCustomObject]@{
					Type        = $c.Type
					Name        = $obj.display_name
					Path        = $obj.path
					Extra       = $c.Extra
					TagsRemoved = ($migTags | ForEach-Object { "$($_.scope)=$($_.tag)" }) -join '; '
				})
		}
	}

	if ($targets.Count -eq 0) {
		$msg = "No destination objects with Migrator tags were found in the current destination scope."
		Write-Host $msg -ForegroundColor Yellow
		Write-Host
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		return
	}

	Write-Output ($targets | Select-Object Type, Name, @{ Name = 'Tags to remove'; Expression = { ($_.TagsRemoved -split '; ' | ForEach-Object { ($_ -split '=', 2)[0] } | Select-Object -Unique) -join ', ' } }) | Format-Table -AutoSize
	Write-Host "The Migrator tags ($($script:MigratorTagScopes -join ', ')) will be removed from the $($targets.Count) object(s) listed above." -ForegroundColor Yellow
	Write-Host "No other configuration is changed. Security Policy rules are not modified." -ForegroundColor Yellow
	Write-Host "WARNING: After cleanup, drift detection no longer recognizes these objects as migrated, and later Copy runs will report them as 'Drift - Source Modified'. Run this only after the migration is complete." -ForegroundColor Red
	Write-Host
	$response = Read-Host "Type CLEANUP to proceed"
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "User response to removing Migrator tags from $($targets.Count) object(s) = " + $response)
	Write-Host
	if ($response -cne "CLEANUP") {
		$msg = "Tag cleanup has been cancelled."
		Write-Host $msg -ForegroundColor Yellow
		Write-Host
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		return
	}

	$cleaned = 0
	$failed = 0
	foreach ($t in $targets) {
		$objUri = "/$dstapipath/api/v1$($t.Path)"
		$resultType = "$($t.Type) Tags"

		# Re-read the object so the PATCH is built from its current state
		$current = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri $objUri -PassThruError
		if (-not $current -or $current.IsError) {
			$err = if ($current) { "[$($current.error_code)] $($current.error_message)" } else { 'Object not found.' }
			$msg = "Failed to read $($t.Type) '$($t.Name)': $err"
			Write-Host $msg -ForegroundColor Red
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
			Add-MigrationResult -ObjectType $resultType -SourceName $t.Name -DestinationName $t.Name -Status 'Failed' -Detail $err
			$failed++
			continue
		}

		$removedTags = @($current.tags | Where-Object { $_.scope -in $script:MigratorTagScopes })
		if ($removedTags.Count -eq 0) {
			$msg = "$($t.Type) '$($t.Name)' no longer has Migrator tags; skipped."
			Write-Host $msg -ForegroundColor DarkGray
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
			continue
		}
		$keptTags = @($current.tags | Where-Object { $_ -and $_.scope -notin $script:MigratorTagScopes })

		# Full object minus read-only fields, with only the tag list replaced. An empty array is sent
		# explicitly so NSX clears the tags when only Migrator tags were present.
		$body = Remove-NsxReadOnlyFields -InputObject $current -ExtraFields $t.Extra
		$body['tags'] = [object[]]@($keptTags | ForEach-Object { [ordered]@{ scope = $_.scope; tag = $_.tag } })
		$json = $body | ConvertTo-Json -Depth 20

		$msg = "Removing Migrator tags from $($t.Type) '$($t.Name)'"
		Write-Host $msg -ForegroundColor Yellow
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)

		$patchResult = Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri $objUri -Body $json -PassThruError
		$removedText = ($removedTags | ForEach-Object { "$($_.scope)=$($_.tag)" }) -join '; '
		if ($patchResult -and $patchResult.IsError) {
			$err = "[$($patchResult.error_code)] $($patchResult.error_message)"
			$msg = "  -> Failed to update $($t.Type) '$($t.Name)': $err"
			Write-Host $msg -ForegroundColor Red
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
			Add-Content -Path $LogFileOutput -Value ($json + "`r`n")
			Add-MigrationResult -ObjectType $resultType -SourceName $t.Name -DestinationName $t.Name -Status 'Failed' -Detail $err
			$failed++
		}
		else {
			Add-MigrationResult -ObjectType $resultType -SourceName $t.Name -DestinationName $t.Name -Status 'Updated' -Detail "Removed tag(s): $removedText"
			$cleaned++
		}
	}

	$msg = "Tag Cleanup Completed: $cleaned object(s) cleaned, $failed failed."
	Write-Host
	Write-Host $msg -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
}

# Copy all Services

Function Invoke-CopyServices {
	param (
		# Optional: only copy these custom service IDs (ordered children-first). $null = copy all services.
		[string[]]$IncludeServiceIds = $null,
		# Optional: only share/copy these system service IDs. Only used together with -IncludeServiceIds.
		[string[]]$IncludeSystemServiceIds = $null
	)
	$serviceFilter = $null
	$serviceFilterOn = ($null -ne $IncludeServiceIds)
	$serviceOrder = @{}
	if ($null -ne $IncludeServiceIds) {
		$serviceFilter = [System.Collections.Generic.HashSet[string]]::new([string[]]@($IncludeServiceIds))
		for ($si = 0; $si -lt $IncludeServiceIds.Count; $si++) { if (-not $serviceOrder.ContainsKey($IncludeServiceIds[$si])) { $serviceOrder[$IncludeServiceIds[$si]] = $si } }
	}

	Write-Host "Copying Services..." -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Copying Services...")

	# Collect services from the source that have not already been created at the destination. We split up not-nested vs nested services because the not-nested should be created first.
	$AllServices = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/services"
	$DestinationServices = $AllServices | Where-Object { $_.is_default -eq $false }
	$SourceServices = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/services?default_service=false")
	if ($serviceFilterOn) {
		$SourceServices = @($SourceServices | Where-Object { $serviceFilter.Contains($_.id) })
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] [PolicySelect] $($SourceServices.Count) required custom service(s) selected for copy.")
	}

	$nestedServices = @($SourceServices | Where-Object { $_.service_entries.resource_type -contains "NestedServiceServiceEntry" })
	$notNestedServices = @($SourceServices | Where-Object { $_.service_entries.resource_type -notcontains "NestedServiceServiceEntry" })

	$combinedServices = $notNestedServices + $NestedServices
	if ($serviceFilterOn) {
		# Selective mode: the dependency resolver already ordered nested child services before their parents
		$combinedServices = @($SourceServices | Sort-Object { $serviceOrder[$_.id] })
	}

	# In Project/VPC mode, system-owned services do not exist in the project scope; they live at the
	# global /infra/services/ path. Fetch all source services (which carry the _system_owned property)
	# so the main loop can detect these and rewrite nested_service_path to the correct global path.
	$AllSourceServices = Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/services"

	# Compare system services at source and destination, and copy any that are missing at the destination
	$SourceSystemServices = @($AllSourceServices | Where-Object { $_.is_default -eq $true -and $_._system_owned -match 'True' })
	if ($serviceFilterOn) {
		# Selective mode: only share/copy the system services referenced by the selected policies
		$sysFilter = @($IncludeSystemServiceIds)
		$SourceSystemServices = @($SourceSystemServices | Where-Object { $sysFilter -ccontains $_.id })
	}
	$DestinationSystemServices = @($AllServices | Where-Object { $_.is_default -eq $true -and $_._system_owned -match 'True' })

	if ($script:DestMode -eq 'project' -or $script:DestMode -eq 'vpc') {
		# System services normally already exist at the default scope (/infra/services). Share those with
		# the Project instead of copying them; only create the ones that are not available to share.
		$defaultScopeIds = Get-DefaultScopeSystemServiceIds
		$sharableIds = @($SourceSystemServices | Where-Object { $defaultScopeIds -ccontains $_.id } | ForEach-Object { $_.id })
		$msg = "System services: $($sharableIds.Count) available at the default scope to share, $(@($SourceSystemServices).Count - $sharableIds.Count) not available."
		Write-Host $msg -ForegroundColor Cyan
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		Confirm-DefaultSystemServiceShare -ServiceIds $sharableIds
		$MissingSystemServices = @($SourceSystemServices | Where-Object { $defaultScopeIds -cnotcontains $_.id -and $AllServices.id -cnotcontains $_.id })
	}
	else {
		$MissingSystemServices = $SourceSystemServices | Where-Object { $DestinationSystemServices.id -cnotcontains $_.id }
	}

	if ($MissingSystemServices.Count -gt 0) {
		$msg = "Found $($MissingSystemServices.Count) missing system service(s). Copying..."
		Write-Host $msg -ForegroundColor Cyan
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)

		foreach ($sysSvc in $MissingSystemServices) {
			$msg = "  Copying system service '$($sysSvc.display_name)'"
			Write-Host $msg -ForegroundColor Cyan
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)

			$entries = @()
			foreach ($entry in $sysSvc.service_entries) {
				$entries += $entry | Select-Object -ExcludeProperty _revision, _last_modified_user, _last_modified_time, _create_user, _create_time, _protection, _system_owned, overridden, marked_for_delete, owner_id, realization_id, unique_id, parent_path, path, relative_path
			}

			$svcPush = [PSCustomObject]@{
				resource_type   = $sysSvc.resource_type
				display_name    = $sysSvc.display_name
				description     = if ($sysSvc.description) { $sysSvc.description } else { "" }
				service_entries = $entries
				service_type    = $sysSvc.service_type
			}

			$json = $svcPush | ConvertTo-Json -Depth 5
			Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/services/$($sysSvc.id)" -Body $json
				Add-PatchResult -ObjectType 'Service (System)' -SourceName $sysSvc.display_name -DestinationName $sysSvc.display_name -Detail 'System service missing at the destination; copied from the source.'
		}

		# Refresh destination services list
		$AllServices = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/services"
		$DestinationServices = $AllServices | Where-Object { $_.is_default -eq $false }
		Write-Host
	}

	# In Project mode, also scan nested service entries for references to non-system default services
	# and pre-copy them at the project scope so that nested-service PATCH calls can resolve them.
	if ($script:DestMode -eq 'project') {

		$SourceDefaultServices = @($AllSourceServices | Where-Object { $_.is_default -eq $true -and $_._system_owned -notmatch 'True' })

		$DefaultSvcsToCopy = [System.Collections.Generic.List[object]]::new()
		foreach ($svc in $nestedServices) {
			foreach ($entry in $svc.service_entries) {
				if ($entry.resource_type -eq 'NestedServiceServiceEntry' -and $entry.nested_service_path) {
					$referencedId = $entry.nested_service_path.split("/")[-1]
					$srcDefault = $SourceDefaultServices | Where-Object { $_.id -ceq $referencedId }
					if ($srcDefault) {
						$dstId = $prefix + $referencedId
						$alreadyQueued = ($DefaultSvcsToCopy | Where-Object { $_.id -ceq $referencedId }).Count -gt 0
						if (-not $alreadyQueued -and ($AllServices.id -cnotcontains $dstId)) {
							$DefaultSvcsToCopy.Add($srcDefault)
						}
					}
				}
			}
		}

		if ($DefaultSvcsToCopy.Count -gt 0) {
			$msg = "Project mode: Pre-copying $($DefaultSvcsToCopy.Count) default service(s) referenced by nested service entries..."
			Write-Host $msg -ForegroundColor Cyan
			Write-Host
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)

			foreach ($defaultSvc in $DefaultSvcsToCopy) {
				$dstSvcId = $prefix + $defaultSvc.id
				$dstSvcName = $prefix + $defaultSvc.display_name
				$msg = "  Pre-copying default service '$($defaultSvc.display_name)' as '$dstSvcName'"
				Write-Host $msg -ForegroundColor Cyan
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)

				$entries = @()
				foreach ($entry in $defaultSvc.service_entries) {
					$entries += $entry | Select-Object -ExcludeProperty _revision, _last_modified_user, _last_modified_time, _create_user, _create_time, _protection, _system_owned, overridden, marked_for_delete, owner_id, realization_id, unique_id, parent_path, path, relative_path
				}

				$svcPush = [PSCustomObject]@{
					resource_type   = $defaultSvc.resource_type
					display_name    = $dstSvcName
					description     = if ($defaultSvc.description) { $defaultSvc.description } else { "" }
					service_entries = $entries
					service_type    = $defaultSvc.service_type
				}

				$json = $svcPush | ConvertTo-Json -Depth 5
				Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/services/$dstSvcId" -Body $json
					Add-PatchResult -ObjectType 'Service (Default)' -SourceName $defaultSvc.display_name -DestinationName $dstSvcName -Detail 'Default service referenced by a nested service; pre-copied to the project scope.'
			}

			# Refresh destination services list so the main loop resolves nested paths correctly
			$AllServices = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/services"
			$DestinationServices = $AllServices | Where-Object { $_.is_default -eq $false }
			Write-Host
		}
	}

	# Accumulate destination paths of created services for VPC Resource Share wiring.
	$CreatedServicePaths = [System.Collections.Generic.List[string]]::new()

	# Cycle through services and create them at the destination. Create nested services last to minimize failure rate due to missing depenencies. 
	Foreach ($svc in $combinedServices) {
		
		$msg = "Working on Service: $($svc.display_name)"
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)

		# Roll up _last_modified_time from service_entries because the parent Service timestamp 
		# does not always update when child entries are modified in NSX-T.
		$maxSourceModified = [long]0
		if ($svc._last_modified_time) { $maxSourceModified = [long]$svc._last_modified_time }
		if ($svc.service_entries) {
			foreach ($entry in $svc.service_entries) {
				if ($entry._last_modified_time -and [long]$entry._last_modified_time -gt $maxSourceModified) {
					$maxSourceModified = [long]$entry._last_modified_time
				}
			}
		}
		if ($maxSourceModified -gt 0) {
			$svc._last_modified_time = $maxSourceModified
		}

		$serviceName = $svc.display_name
		$serviceId = $svc.id
		
		# Check if service already exists at destination
		$lookupServiceId = if ($Prefix) { $prefix + $serviceId } else { $serviceId }
		$existingDestService = $DestinationServices | Where-Object { $_.id -eq $lookupServiceId }

		if ($existingDestService) {
			
			# Roll up properties for destination as well for accurate comparison
			$maxDestModified = [long]0
			if ($existingDestService._last_modified_time) { $maxDestModified = [long]$existingDestService._last_modified_time }
			$destManualModified = $false
			if ($existingDestService._last_modified_user -ne $DestinationUsername) { $destManualModified = $true }
			
			if ($existingDestService.service_entries) {
				foreach ($entry in $existingDestService.service_entries) {
					if ($entry._last_modified_time -and [long]$entry._last_modified_time -gt $maxDestModified) {
						$maxDestModified = [long]$entry._last_modified_time
					}
					if ($entry._last_modified_user -and $entry._last_modified_user -ne $DestinationUsername) {
						$destManualModified = $true
					}
				}
			}
			
			if ($maxDestModified -gt 0) {
				$existingDestService._last_modified_time = $maxDestModified
			}
			if ($destManualModified) {
				$existingDestService._last_modified_user = "ManualUser" # Override so Test-ObjectDrift catches it
			}

			$driftState = Test-ObjectDrift -SourceObject $svc -DestinationObject $existingDestService -DestinationUsername $DestinationUsername
			
			$sourceModifiedStr = if ($svc._last_modified_time) { (Get-Date "1970-01-01T00:00:00Z").AddMilliseconds([long]$svc._last_modified_time).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") } else { "Unknown" }
			$destModifiedStr = if ($existingDestService._last_modified_time) { (Get-Date "1970-01-01T00:00:00Z").AddMilliseconds([long]$existingDestService._last_modified_time).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") } else { "Unknown" }
			$lastSyncTag = $existingDestService.tags | Where-Object { $_.scope -eq "Migrator-LastSync" }
			$lastSyncStr = if ($lastSyncTag) { (Get-Date "1970-01-01T00:00:00Z").AddMilliseconds([long]$lastSyncTag.tag).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") } else { "Never" }
			
			if ($driftState.DestinationDrift) {
				$warnMsg = "Drift detected for Service '$serviceName' (modified at destination). (Manual Update Required)"
				Write-Host $warnMsg -ForegroundColor Yellow
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $warnMsg)
					Add-MigrationResult -ObjectType 'Service' -SourceName $serviceName -DestinationName $($existingDestService.display_name) -Status 'Drift - Destination Modified' -Detail 'Modified manually at the destination after it was migrated.' -SourceModified $sourceModifiedStr -DestinationModified $destModifiedStr -LastSync $lastSyncStr
				
				$csvObj = [PSCustomObject]@{
					SourceName = $svc.display_name
					DestinationName = $existingDestService.display_name
					ObjectType = "Service"
					Status = "Drift Detected (Destination Modified)"
					SourceLastModified = $sourceModifiedStr
					DestinationLastModified = $destModifiedStr
					DestinationLastSync = $lastSyncStr
					Timestamp = (Get-Date).ToString()
				}
				$exportsuceeds = $false
				Do {
					Try {
						$csvObj | Export-Csv -Path $DriftReportOutput -Append -NoTypeInformation
						$exportsuceeds = $true
					}
					Catch [System.IO.IOException] {
						Write-Host "Error! The `$DriftReportOutput file is open. Please close the file. Hit enter to resume the script AFTER the file is closed." -ForegroundColor Yellow
						Read-Host 
					}
					Catch {
						Write-Host "An error occurred while attempting to write to `$DriftReportOutput. Resolve this issue before continuing." -ForegroundColor Red
						Read-Host 
					}
				} Until ($exportsuceeds)
				continue
			}
			
			if (-not $driftState.SourceDrift) {
				Add-MigrationResult -ObjectType 'Service' -SourceName $serviceName -DestinationName $($existingDestService.display_name) -Status 'Up To Date' -Detail 'Destination matches the source (no changes since last sync).' -SourceModified $sourceModifiedStr -DestinationModified $destModifiedStr -LastSync $lastSyncStr
				continue
			}
			
			if ($SyncMode -eq 'ReportOnly') {
				$msg = "Drift detected for Service '$serviceName' (modified at source). (Manual Update Required)"
				Write-Host $msg -ForegroundColor Cyan
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
						Add-MigrationResult -ObjectType 'Service' -SourceName $serviceName -DestinationName $($existingDestService.display_name) -Status 'Drift - Source Modified' -Detail ('Modified at the source since the last sync; SyncMode is ReportOnly so the destination was not updated.' + $(if ($lastSyncStr -eq 'Never') { ' This object was not created by the Migrator (no Migrator-LastSync tag).' } else { '' }) ) -SourceModified $sourceModifiedStr -DestinationModified $destModifiedStr -LastSync $lastSyncStr
				
				$csvObj = [PSCustomObject]@{
					SourceName = $svc.display_name
					DestinationName = $existingDestService.display_name
					ObjectType = "Service"
					Status = "Drift Detected (Source Modified)"
					SourceLastModified = $sourceModifiedStr
					DestinationLastModified = $destModifiedStr
					DestinationLastSync = $lastSyncStr
					Timestamp = (Get-Date).ToString()
				}
				$exportsuceeds = $false
				Do {
					Try {
						$csvObj | Export-Csv -Path $DriftReportOutput -Append -NoTypeInformation
						$exportsuceeds = $true
					}
					Catch [System.IO.IOException] {
						Write-Host "Error! The `$DriftReportOutput file is open. Please close the file. Hit enter to resume the script AFTER the file is closed." -ForegroundColor Yellow
						Read-Host 
					}
					Catch {
						Write-Host "An error occurred while attempting to write to `$DriftReportOutput. Resolve this issue before continuing." -ForegroundColor Red
						Read-Host 
					}
				} Until ($exportsuceeds)
				continue
			}
			
			$msg = "Drift detected for Service '$serviceName' (modified at source). Syncing changes..."
			Write-Host $msg -ForegroundColor Cyan
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		}
		else {
			$msg = "Cloning Service '$serviceName'..."
			Write-Host $msg -ForegroundColor Green
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		}

		$tags = @()

		If ($Prefix) {
			$serviceName = $prefix + $serviceName
			$serviceId = $prefix + $serviceId
			
			If ($($DestinationServices.id) -ccontains $($svc.id) -and $($DestinationServices.display_name) -ccontains $($svc.display_name)) {
				Write-Host "Duplicate found for $($svc.display_name) with ID $($svc.id)" -ForegroundColor DarkGray
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Duplicate found for $($svc.display_name) with ID $($svc.id)")
				$temp = "" | Select-Object scope, tag
				$temp.scope = "Mig-Service"
				$temp.tag = "Duplicate"
				$tags += $temp
			}
			elseif ($($DestinationServices.id) -ccontains $($svc.id)) {
				Write-Host "Duplicate ID found for $($svc.display_name) with ID $($svc.id)" -ForegroundColor DarkGray
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Duplicate ID found for $($svc.display_name) with ID $($svc.id)")
				$temp = "" | Select-Object scope, tag
				$temp.scope = "Mig-Service"
				$temp.tag = "Duplicate-ID"
				$tags += $temp
			}
			elseif ($($DestinationServices.display_name) -ccontains $($svc.display_name)) {
				Write-Host "Duplicate Display Name found for $($svc.display_name) with ID $($svc.id)" -ForegroundColor DarkGray
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Duplicate Display Name found for $($svc.display_name) with ID $($svc.id)")
				$temp = "" | Select-Object scope, tag
				$temp.scope = "Mig-Service"
				$temp.tag = "Duplicate-Name"
				$tags += $temp
			}
			
			$temp = "" | Select-Object scope, tag
			$temp.scope = "Mig-Source"
			$temp.tag = $SourceNsxManager
			$tags += $temp

			$temp = "" | Select-Object scope, tag
			$temp.scope = "Mig-Prefix"
			$temp.tag = $prefix
			$tags += $temp
		}

		if ($svc.tags) {
			$tags += $svc.tags
		}
		
		$services = @()
		Foreach ($entry in $svc.service_entries) {
			if ($entry.nested_service_path) {
				$entryId = ($entry.nested_service_path).split("/")[-1]
				# System-owned services only exist at the global /infra/services/ path and are not
				# automatically scoped into a project or VPC. Use the global path directly.
				$srcNestedSvc = if ($AllSourceServices) { $AllSourceServices | Where-Object { $_.id -ceq $entryId } } else { $null }
				if ($srcNestedSvc -and ($srcNestedSvc._system_owned -match 'True')) {
					$entry.nested_service_path = Get-SystemServiceRefPath -Id $entryId
				}
				else {
					$nestedEntryMatch = $AllServices | Where-Object { ($_.id -ceq $entryId) }
					if ($nestedEntryMatch) {
						$entry.nested_service_path = $nestedEntryMatch.path
					}
					else {
						$entry.nested_service_path = $entry.nested_service_path -replace "/.*infra/services/", "/$dstinfrapath/services/$prefix"
					}
				}
			}
			$services += $entry | Select-Object -ExcludeProperty _revision, _last_modified_user, _last_modified_time, _create_user, _create_time, _protection, _system_owned, overridden, marked_for_delete, owner_id, realization_id, unique_id, parent_path, path, relative_path
		}
		
		if ($svc.description -ne $null) {
			$description = $svc.description
		}
		else {
			$description = ""
		}
		
		# Add Migrator-LastSync tag
		$syncTag = New-Object psobject -Property @{
			scope = "Migrator-LastSync"
			tag = $svc._last_modified_time.ToString()
		}
		# Remove any existing Migrator-LastSync tags before adding the new one
		$tags = @($tags | Where-Object { $_.scope -ne "Migrator-LastSync" })
		$tags += $syncTag

		$servicesPush = New-Object psobject -Property @{
			resource_type   = $svc.resource_type
			display_name    = $serviceName
			description     = $description
			service_entries = $services
			service_type    = $svc.service_type
			tags            = $tags
		}
		
		$json = $servicesPush | ConvertTo-Json -Depth 5
	
		# Compare source and destination entries to find deletions during sync
		if ($existingDestService -and $existingDestService.service_entries) {
			$sourceEntryIds = @()
			if ($svc.service_entries) {
				$sourceEntryIds = @($svc.service_entries | Where-Object { $_.id } | Select-Object -ExpandProperty id)
			}
			foreach ($destEntry in $existingDestService.service_entries) {
				if ($destEntry.id -and $sourceEntryIds -notcontains $destEntry.id) {
					$delMsg = "Removing deleted service entry '$($destEntry.display_name)' from Service '$serviceName'..."
					Write-Host $delMsg -ForegroundColor Yellow
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $delMsg)
					
					Invoke-NSXRequest -Method 'DELETE' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/services/$serviceId/service-entries/$($destEntry.id)"
				}
			}
		}

		Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/services/$serviceId" -Body $json
		Add-PatchResult -ObjectType 'Service' -SourceName $svc.display_name -DestinationName $serviceName -Existing ([bool]$existingDestService) -Duplicate (Get-DuplicateTag $tags)

		if ($script:DestMode -eq 'vpc') {
			$CreatedServicePaths.Add("/$dstinfrapath/services/$serviceId")
		}
		
	}
	# In VPC mode, share all created services (always Project-level) with every VPC.
	if ($script:DestMode -eq 'vpc' -and $CreatedServicePaths.Count -gt 0) {
		Add-SharedResources -Paths $CreatedServicePaths.ToArray()
	}

	# Collect the latest Services data after all copy operations are complete
	$AllServices = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/services"
	#$DestinationServices = (Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/services?default_service=false")
	$DestinationServices = $AllServices | Where-Object { $_.is_default -eq $false }
	if ($prefix) {
		$SourceServices = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/services?default_service=false") | Where-Object { $DestinationServices.id -cnotcontains ($prefix + $_.id) } 
	}
 else {
		$SourceServices = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/services?default_service=false") | Where-Object { $DestinationServices.id -cnotcontains $_.id }
	}
	
	if ($serviceFilterOn) {
		$SourceServices = @($SourceServices | Where-Object { $serviceFilter.Contains($_.id) })
	}

	# If any Services remain that have not been successfully copied then print them to screen and create a log entry
	If ($SourceServices) {
		$msg = "In summary, the following Services could not been copied:"
		Write-Host $msg -ForegroundColor Yellow
		Write-Host
		$SourceServices.display_name
		Write-Host
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		Add-Content -Path $LogFileOutput -Value $SourceServices.display_name
	}
	
	Write-Host "Copying Services Completed..." -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Copying Services Completed...")
}

# Copy all Custom Attributes 

Function Invoke-CopyAttributes {
	param (
		# Optional: only copy these values, e.g. @{ CUSTOM_URL = @('a.com'); DOMAIN_NAME = @('*.b.com') }. $null = copy all.
		[hashtable]$IncludeAttributes = $null
	)

	Write-Host "Copying Custom Attributes..." -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Copying Custom Attributes...")

	$DestinationAttributes = (Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/context-profiles/attributes?attribute_source=CUSTOM").attributes
	$SourceAttributes = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/context-profiles/attributes?attribute_source=CUSTOM").attributes | Select-Object key, value, datatype
	$CustomUrls = ($SourceAttributes | Where-Object { $_.key -eq "CUSTOM_URL" -and ($DestinationAttributes | Where-Object { $_.key -eq "CUSTOM_URL" }).value -notcontains $_.value }).value
	$CustomDomains = ($SourceAttributes | Where-Object { $_.key -eq "DOMAIN_NAME" }).value | Where-Object { ($DestinationAttributes | Where-Object { $_.key -eq "DOMAIN_NAME" }).value -notcontains $_ }
	if ($null -ne $IncludeAttributes) {
		# Selective mode: only the custom values referenced by the required Context Profiles
		$wantUrls = @($IncludeAttributes['CUSTOM_URL'])
		$wantDomains = @($IncludeAttributes['DOMAIN_NAME'])
		$CustomUrls = @($CustomUrls | Where-Object { $wantUrls -contains $_ })
		$CustomDomains = @($CustomDomains | Where-Object { $wantDomains -contains $_ })
		$alreadyThere = ($wantUrls.Count + $wantDomains.Count) - ($CustomUrls.Count + $CustomDomains.Count)
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] [PolicySelect] Custom attributes: $($CustomUrls.Count + $CustomDomains.Count) to add, $alreadyThere already present at the destination.")
		foreach ($v in $wantUrls) { if ($v -and $CustomUrls -notcontains $v) { Add-MigrationResult -ObjectType 'Custom Attribute' -SourceName "CUSTOM_URL: $v" -DestinationName "CUSTOM_URL: $v" -Status 'Up To Date' -Detail 'Already present at the destination.' } }
		foreach ($v in $wantDomains) { if ($v -and $CustomDomains -notcontains $v) { Add-MigrationResult -ObjectType 'Custom Attribute' -SourceName "DOMAIN_NAME: $v" -DestinationName "DOMAIN_NAME: $v" -Status 'Up To Date' -Detail 'Already present at the destination.' } }
	}

	
	If ($CustomUrls) {
		$msg = "Working on the following Custom URLs:`n$CustomUrls"
		Write-Host $msg -ForegroundColor Green
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		
		$tmpCriteria = New-Object psobject -Property @{
			key      = "CUSTOM_URL"
			datatype = "STRING"
			value    = @($CustomUrls)
		}
		
		$json = $tmpCriteria | ConvertTo-Json -Depth 5
		
		Invoke-NSXRequest -Method 'POST' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/context-profiles/custom-attributes/default?action=add" -body $json
		foreach ($attrValue in @($CustomUrls)) {
			Add-PatchResult -ObjectType 'Custom Attribute' -SourceName "CUSTOM_URL: $attrValue" -DestinationName "CUSTOM_URL: $attrValue"
		}
		
	}

	If ($CustomDomains) {
		$msg = "Working on the following Domain Names:`n$CustomDomains"
		Write-Host $msg -ForegroundColor Green
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		
		$tmpCriteria = New-Object psobject -Property @{
			key      = "DOMAIN_NAME"
			datatype = "STRING"
			value    = @($CustomDomains)
		}
		
		$json = $tmpCriteria | ConvertTo-Json -Depth 5
		
		Invoke-NSXRequest -Method 'POST' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/context-profiles/custom-attributes/default?action=add" -body $json
		foreach ($attrValue in @($CustomDomains)) {
			Add-PatchResult -ObjectType 'Custom Attribute' -SourceName "DOMAIN_NAME: $attrValue" -DestinationName "DOMAIN_NAME: $attrValue"
		}
	}

	$DestinationAttributes = (Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/context-profiles/attributes?attribute_source=CUSTOM").attributes
	$SourceAttributes = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/context-profiles/attributes?attribute_source=CUSTOM").attributes | Select-Object key, value, datatype
	$CustomUrls = ($SourceAttributes | Where-Object { $_.key -eq "CUSTOM_URL" -and ($DestinationAttributes | Where-Object { $_.key -eq "CUSTOM_URL" }).value -notcontains $_.value }).value
	$CustomDomains = ($SourceAttributes | Where-Object { $_.key -eq "DOMAIN_NAME" }).value | Where-Object { ($DestinationAttributes | Where-Object { $_.key -eq "DOMAIN_NAME" }).value -notcontains $_ }
	if ($null -ne $IncludeAttributes) {
		$CustomUrls = @($CustomUrls | Where-Object { $wantUrls -contains $_ })
		$CustomDomains = @($CustomDomains | Where-Object { $wantDomains -contains $_ })
	}

	# If any Attributes remain that have not been successfully copied then print them to screen and create a log entry
	If ($CustomUrls) {
		$msg = "In summary, the following Custom Urls could not been copied:"
		Write-Host $msg -ForegroundColor Yellow
		Write-Host
		$CustomUrls
		Write-Host
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		Add-Content -Path $LogFileOutput -Value $CustomUrls
	}
	
	If ($CustomDomains) {
		$msg = "In summary, the following Custom Domains could not been copied:"
		Write-Host $msg -ForegroundColor Yellow
		Write-Host
		$CustomDomains
		Write-Host
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		Add-Content -Path $LogFileOutput -Value $CustomDomains
	}
	
	Write-Host "Copying Attributes Completed..." -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Copying Attributes Completed...")
	
}

# Copy all Profiles

Function Invoke-CopyContextProfiles {
	param (
		# Optional: only copy these source context profile IDs. $null = copy all custom profiles.
		[string[]]$IncludeProfileIds = $null
	)
	$profileFilterOn = ($null -ne $IncludeProfileIds)
	$profileFilter = @($IncludeProfileIds)

	Write-Host "Copying Context Profiles..." -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Copying Context Profiles...")

	# Collect all Context Profiles
	$AllContextProfiles = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/context-profiles/"
	$DestinationContextProfiles = $AllContextProfiles | Where-Object { $_._system_owned -match "False" }
	$SourceContextProfiles = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/context-profiles/") | Where-Object { $_._system_owned -match "False" }
	if ($profileFilterOn) {
		$SourceContextProfiles = @($SourceContextProfiles | Where-Object { $profileFilter -ccontains $_.id })
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] [PolicySelect] $($SourceContextProfiles.Count) required context profile(s) selected for copy.")
	}

	# Accumulate destination paths of created context profiles for VPC Resource Share wiring.
	$CreatedProfilePaths = [System.Collections.Generic.List[string]]::new()

	# Cycle through each Context Profile and create them at the destination
	Foreach ($cprofile in $SourceContextProfiles) {
		
		$msg = "Working on Context Profile: $($cprofile.display_name)"
		# Suppress console output for skipped objects by default to reduce clutter
		# Write-Host $msg -ForegroundColor Green
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		
		$cprofileName = $cprofile.display_name
		$cprofileId = $cprofile.id
		$srcProfileName = $cprofile.display_name

		# Check if context profile already exists at destination
		$lookupProfileId = if ($Prefix) { $prefix + $cprofileId } else { $cprofileId }
		$existingDestProfile = $DestinationContextProfiles | Where-Object { $_.id -eq $lookupProfileId }

		if ($existingDestProfile) {
			
			$destManualModified = $false
			if ($existingDestProfile._last_modified_user -ne $DestinationUsername) { $destManualModified = $true }
			
			if ($destManualModified) {
				$existingDestProfile._last_modified_user = "ManualUser" # Override so Test-ObjectDrift catches it
			}

			$driftState = Test-ObjectDrift -SourceObject $cprofile -DestinationObject $existingDestProfile -DestinationUsername $DestinationUsername
			
			$sourceModifiedStr = if ($cprofile._last_modified_time) { (Get-Date "1970-01-01T00:00:00Z").AddMilliseconds([long]$cprofile._last_modified_time).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") } else { "Unknown" }
			$destModifiedStr = if ($existingDestProfile._last_modified_time) { (Get-Date "1970-01-01T00:00:00Z").AddMilliseconds([long]$existingDestProfile._last_modified_time).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") } else { "Unknown" }
			$lastSyncTag = $existingDestProfile.tags | Where-Object { $_.scope -eq "Migrator-LastSync" }
			$lastSyncStr = if ($lastSyncTag) { (Get-Date "1970-01-01T00:00:00Z").AddMilliseconds([long]$lastSyncTag.tag).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") } else { "Never" }
			
			if ($driftState.DestinationDrift) {
				$warnMsg = "Drift detected for Context Profile '$cprofileName' (modified at destination). (Manual Update Required)"
				Write-Host $warnMsg -ForegroundColor Yellow
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $warnMsg)
					Add-MigrationResult -ObjectType 'Context Profile' -SourceName $cprofileName -DestinationName $($existingDestProfile.display_name) -Status 'Drift - Destination Modified' -Detail 'Modified manually at the destination after it was migrated.' -SourceModified $sourceModifiedStr -DestinationModified $destModifiedStr -LastSync $lastSyncStr
				
				$csvObj = [PSCustomObject]@{
					SourceName = $cprofile.display_name
					DestinationName = $existingDestProfile.display_name
					ObjectType = "Context Profile"
					Status = "Drift Detected (Destination Modified)"
					SourceLastModified = $sourceModifiedStr
					DestinationLastModified = $destModifiedStr
					DestinationLastSync = $lastSyncStr
					Timestamp = (Get-Date).ToString()
				}
				$exportsuceeds = $false
				Do {
					Try {
						$csvObj | Export-Csv -Path $DriftReportOutput -Append -NoTypeInformation
						$exportsuceeds = $true
					}
					Catch [System.IO.IOException] {
						Write-Host "Error! The `$DriftReportOutput file is open. Please close the file. Hit enter to resume the script AFTER the file is closed." -ForegroundColor Yellow
						Read-Host 
					}
					Catch {
						Write-Host "An error occurred while attempting to write to `$DriftReportOutput. Resolve this issue before continuing." -ForegroundColor Red
						Read-Host 
					}
				} Until ($exportsuceeds)
				continue
			}
			
			if (-not $driftState.SourceDrift) {
				Add-MigrationResult -ObjectType 'Context Profile' -SourceName $cprofileName -DestinationName $($existingDestProfile.display_name) -Status 'Up To Date' -Detail 'Destination matches the source (no changes since last sync).' -SourceModified $sourceModifiedStr -DestinationModified $destModifiedStr -LastSync $lastSyncStr
				continue
			}
			
			if ($SyncMode -eq 'ReportOnly') {
				$msg = "Drift detected for Context Profile '$cprofileName' (modified at source). (Manual Update Required)"
				Write-Host $msg -ForegroundColor Cyan
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
						Add-MigrationResult -ObjectType 'Context Profile' -SourceName $cprofileName -DestinationName $($existingDestProfile.display_name) -Status 'Drift - Source Modified' -Detail ('Modified at the source since the last sync; SyncMode is ReportOnly so the destination was not updated.' + $(if ($lastSyncStr -eq 'Never') { ' This object was not created by the Migrator (no Migrator-LastSync tag).' } else { '' }) ) -SourceModified $sourceModifiedStr -DestinationModified $destModifiedStr -LastSync $lastSyncStr
				
				$csvObj = [PSCustomObject]@{
					SourceName = $cprofile.display_name
					DestinationName = $existingDestProfile.display_name
					ObjectType = "Context Profile"
					Status = "Drift Detected (Source Modified)"
					SourceLastModified = $sourceModifiedStr
					DestinationLastModified = $destModifiedStr
					DestinationLastSync = $lastSyncStr
					Timestamp = (Get-Date).ToString()
				}
				$exportsuceeds = $false
				Do {
					Try {
						$csvObj | Export-Csv -Path $DriftReportOutput -Append -NoTypeInformation
						$exportsuceeds = $true
					}
					Catch [System.IO.IOException] {
						Write-Host "Error! The `$DriftReportOutput file is open. Please close the file. Hit enter to resume the script AFTER the file is closed." -ForegroundColor Yellow
						Read-Host 
					}
					Catch {
						Write-Host "An error occurred while attempting to write to `$DriftReportOutput. Resolve this issue before continuing." -ForegroundColor Red
						Read-Host 
					}
				} Until ($exportsuceeds)
				continue
			}
			
			$msg = "Drift detected for Context Profile '$cprofileName' (modified at source). Syncing changes..."
			Write-Host $msg -ForegroundColor Cyan
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		}
		else {
			$msg = "Cloning Context Profile '$cprofileName'..."
			Write-Host $msg -ForegroundColor Green
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		}

		$tags = @()

		if ($prefix) {
			$cprofileName = $prefix + $cprofileName
			$cprofileId = $prefix + $cprofileId
			
			If ($($DestinationContextProfiles.id) -ccontains $($cprofile.id) -and $($DestinationContextProfiles.display_name) -ccontains $($cprofile.display_name)) {
				Write-Host "Duplicate found for $($cprofile.display_name) with ID $($cprofile.id)" -ForegroundColor DarkGray
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Duplicate found for $($cprofile.display_name) with ID $($cprofile.id)")
				$temp = "" | Select-Object scope, tag
				$temp.scope = "Mig-Profile"
				$temp.tag = "Duplicate"
				$tags += $temp
			}
			elseif ($($DestinationContextProfiles.id) -ccontains $($cprofile.id)) {
				Write-Host "Duplicate ID found for $($cprofile.display_name) with ID $($cprofile.id)" -ForegroundColor DarkGray
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Duplicate ID found for $($cprofile.display_name) with ID $($cprofile.id)")
				$temp = "" | Select-Object scope, tag
				$temp.scope = "Mig-Profile"
				$temp.tag = "Duplicate-ID"
				$tags += $temp
			}
			elseif ($($DestinationContextProfiles.display_name) -ccontains $($cprofile.display_name)) {
				Write-Host "Duplicate Display Name found for $($cprofile.display_name) with ID $($cprofile.id)" -ForegroundColor DarkGray
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Duplicate Display Name found for $($cprofile.display_name) with ID $($cprofile.id)")
				$temp = "" | Select-Object scope, tag
				$temp.scope = "Mig-Profile"
				$temp.tag = "Duplicate-Name"
				$tags += $temp
			}
			
			$temp = "" | Select-Object scope, tag
			$temp.scope = "Mig-Source"
			$temp.tag = $SourceNsxManager
			$tags += $temp

			$temp = "" | Select-Object scope, tag
			$temp.scope = "Mig-Prefix"
			$temp.tag = $prefix
			$tags += $temp
		}

		if ($cprofile.tags) {
			$tags += $cprofile.tags
		}
		
		# Add Migrator-LastSync tag
		$syncTag = New-Object psobject -Property @{
			scope = "Migrator-LastSync"
			tag = $cprofile._last_modified_time.ToString()
		}
		# Remove any existing Migrator-LastSync tags before adding the new one
		$tags = @($tags | Where-Object { $_.scope -ne "Migrator-LastSync" })
		$tags += $syncTag

		if ($cprofile.tags) {
			$cprofile.tags = $tags
		}
		elseif ($tags) {
			$cprofile | Add-Member -MemberType NoteProperty -Name tags -Value $tags
		}

		$attributeArray = @()
		Foreach ($attribute in $cprofile.attributes) {
			$attributeArray += $attribute | Select-Object -ExcludeProperty attribute_source, custom_url_partial_match
		}
	
		$cprofile.display_name = $cprofileName
		$cprofile.attributes = $attributeArray
		$json = $cprofile | Select-Object -ExcludeProperty path, id, _revision, _last_modified_user, _last_modified_time, _create_user, _create_time, _protection, _system_owned, overridden, marked_for_delete, owner_id, realization_id, unique_id, parent_path, relative_path | ConvertTo-Json -Depth 5
		
		Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/context-profiles/$cprofileId" -Body $json
		Add-PatchResult -ObjectType 'Context Profile' -SourceName $srcProfileName -DestinationName $cprofileName -Existing ([bool]$existingDestProfile) -Duplicate (Get-DuplicateTag $tags)

		if ($script:DestMode -eq 'vpc') {
			$CreatedProfilePaths.Add("/$dstinfrapath/context-profiles/$cprofileId")
		}
	}

	# In VPC mode, share all created context profiles (always Project-level) with every VPC.
	if ($script:DestMode -eq 'vpc' -and $CreatedProfilePaths.Count -gt 0) {
		Add-SharedResources -Paths $CreatedProfilePaths.ToArray()
	}
	
	# Collect the latest Context Profile data after all copy operations are complete
	$AllContextProfiles = (Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/context-profiles/") 
	$DestinationContextProfiles = $AllContextProfiles | Where-Object { $_._system_owned -match "False" }
	$SourceContextProfiles = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/context-profiles/") | Where-Object { $_._system_owned -match "False" } | Where-Object { $DestinationContextProfiles.id -cnotcontains ($prefix + $_.id) -and (-not $profileFilterOn -or $profileFilter -ccontains $_.id) } | Select-Object -ExcludeProperty _revision, _last_modified_user, _last_modified_time, _create_user, _create_time, _protection, _system_owned, overridden, marked_for_delete, owner_id, realization_id, unique_id, parent_path, relative_path, id

	
	# If any Context Profiles remain that have not been successfully copied then print them to screen and create a log entry
	If ($SourceContextProfiles) {
		$msg = "In summary, the following Context Profiles could not been copied:"
		Write-Host $msg -ForegroundColor Yellow
		Write-Host
		$SourceContextProfiles.display_name
		Write-Host
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		Add-Content -Path $LogFileOutput -Value $SourceContextProfiles.display_name
	}
	
	Write-Host "Copying Context Profiles Completed..." -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Copying Context Profiles Completed...")
}

# Copy all DFW Security Policies & Rules

Function Invoke-CopySecurityPolicies {
	param (
		# Optional: only copy these source security policy paths. $null = copy all policies.
		[string[]]$IncludePolicyPaths = $null,
		# Optional: source policy paths to leave out (e.g. a required dependency failed to migrate).
		[string[]]$SkipPolicyPaths = @()
	)
	$policyFilterOn = ($null -ne $IncludePolicyPaths)
	$policyFilter = @($IncludePolicyPaths | Where-Object { $SkipPolicyPaths -cnotcontains $_ })

	Write-Host "Copying Security Policies and their associated Rules for the distributed firewall..." -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Copying Security Policies and their associated Rules for the distributed firewall...")

	# Collect all DFW Rules from the source NSX Manager
	
	$SourceRules = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/search/query?query=resource_type:Rule AND parent_path:(*security-policies*)")  | Where-Object { ($_._create_user -notmatch "system") -and ($_._system_owned -notmatch "true") -and ($_.is_default -notmatch "true") } | Select-Object -ExcludeProperty _create_time, _create_user, _links, _protection, _revision, _schema, _self, _system_owned, children, is_default, is_default, marked_for_delete, origin_site_id, overridden, owner_id, realization_id, relative_path, remote_path, rule_id, unique_id, path
	$DestinationRules = (Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/search/query?query=resource_type:Rule AND parent_path:(*security-policies*)") | Where-Object { ($_._create_user -notmatch "system") -and ($_._system_owned -notmatch "true") -and ($_.is_default -notmatch "true") } | Select-Object -ExcludeProperty _create_time, _create_user, _links, _protection, _revision, _schema, _self, _system_owned, children, is_default, is_default, marked_for_delete, origin_site_id, overridden, owner_id, realization_id, relative_path, remote_path, rule_id, unique_id, path
	if ($policyFilterOn) {
		# Selective mode: only the rules of the selected policies (also limits the Project-mode default-service pre-copy below)
		$SourceRules = @($SourceRules | Where-Object { $policyFilter -ccontains $_.parent_path })
	}

	# Fetch all source services and context profiles (which carry the _system_owned
	# property) so the rule-processing loop can detect these and avoid prefixing them,
	# or rewrite their paths correctly if DestMode is project or vpc.
	$AllSourceSvcsSP = Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/services"
	$AllSrcProfilesSP = Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/context-profiles/"

	# In Project mode, non-system default services are not automatically
	# available in the project scope. Scan all source rules to identify referenced resources and
	# pre-copy any that are missing to the destination project scope so that path rewriting in the
	# rule-processing loop below resolves to valid prefixed objects.
	if ($script:DestMode -eq 'project') {

		# --- Pre-copy default services referenced in rules ---
		# Exclude system-owned services; those will be referenced via the global /infra/services/ path.
		$SrcDefaultSvcsSP = @($AllSourceSvcsSP | Where-Object { $_.is_default -eq $true -and $_._system_owned -notmatch 'True' })
		$AllDstSvcsSP = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/services"

		$DefaultSvcsToCopySP = [System.Collections.Generic.List[object]]::new()
		foreach ($rule in $SourceRules) {
			foreach ($svcPath in $rule.services) {
				$svcId = $svcPath.split("/")[-1]
				$srcDefault = $SrcDefaultSvcsSP | Where-Object { $_.id -ceq $svcId }
				if ($srcDefault) {
					$dstId = $prefix + $svcId
					$alreadyQueued = ($DefaultSvcsToCopySP | Where-Object { $_.id -ceq $svcId }).Count -gt 0
					if (-not $alreadyQueued -and ($AllDstSvcsSP.id -cnotcontains $dstId)) {
						$DefaultSvcsToCopySP.Add($srcDefault)
					}
				}
			}
		}

		if ($DefaultSvcsToCopySP.Count -gt 0) {
			$msg = "Project mode: Pre-copying $($DefaultSvcsToCopySP.Count) default service(s) referenced by security policy rules..."
			Write-Host $msg -ForegroundColor Cyan
			Write-Host
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)

			foreach ($defaultSvc in $DefaultSvcsToCopySP) {
				$dstSvcId = $prefix + $defaultSvc.id
				$dstSvcName = $prefix + $defaultSvc.display_name
				$msg = "  Pre-copying default service '$($defaultSvc.display_name)' as '$dstSvcName'"
				Write-Host $msg -ForegroundColor Cyan
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)

				$entries = @()
				foreach ($entry in $defaultSvc.service_entries) {
					$entries += $entry | Select-Object -ExcludeProperty _revision, _last_modified_user, _last_modified_time, _create_user, _create_time, _protection, _system_owned, overridden, marked_for_delete, owner_id, realization_id, unique_id, parent_path, path, relative_path
				}

				$svcPush = [PSCustomObject]@{
					resource_type   = $defaultSvc.resource_type
					display_name    = $dstSvcName
					description     = if ($defaultSvc.description) { $defaultSvc.description } else { "" }
					service_entries = $entries
					service_type    = $defaultSvc.service_type
				}

				$json = $svcPush | ConvertTo-Json -Depth 5
				Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/services/$dstSvcId" -Body $json
					Add-PatchResult -ObjectType 'Service (Default)' -SourceName $defaultSvc.display_name -DestinationName $dstSvcName -Detail 'Default service referenced by a security policy rule; pre-copied to the project scope.'
			}
			Write-Host
		}

	}

	Foreach ($Domain in $DomainMap) {
	
		# Collect all Security Policies for the specified domain and put them into separate variables

		$DestinationPolicies = (Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $Domain.DestinationDomainID -ObjectType 'securitypolicy')/security-policies") | Where-Object { $_.is_default -match "False" -and $_._system_owned -match "False" }
		$SourcePolicies = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$($Domain.SourceDomainID)/security-policies") | Where-Object { $_.is_default -match "False" -and $_._system_owned -match "False" } | Select-Object -ExcludeProperty _revision, _create_user, _create_time, _protection, _system_owned, overridden, marked_for_delete, owner_id, realization_id, unique_id, parent_path, relative_path, remote_path, connectivity_strategy, default_rule_id, internal_sequence_number, is_default, lock_modified_by, lock_modified_time, logging_enabled, origin_site_id, rule_count, target_type, resource_type
		if ($policyFilterOn) {
			# Selective mode: only the selected policies, in source sequence order so their relative order is preserved
			$SourcePolicies = @($SourcePolicies | Where-Object { $policyFilter -ccontains $_.path } | Sort-Object { [long]$_.sequence_number })
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] [PolicySelect] Domain '$($Domain.SourceDomainID)': $($SourcePolicies.Count) selected security policy(ies) to process.")
		}

		$lastPolicySequence = ($DestinationPolicies.sequence_number | Measure-Object -Maximum).Maximum

		$emergencyCount = ($SourcePolicies | Where-Object { $_.category -eq 'Emergency' }).Count
		$minInfraSeq = ($DestinationPolicies | Where-Object { $_.category -eq 'Infrastructure' }).sequence_number | Measure-Object -Minimum | Select-Object -ExpandProperty Minimum
		if ($null -eq $minInfraSeq) {
			$emergencyPolicySequence = 0
		} else {
			$emergencyPolicySequence = $minInfraSeq - ($emergencyCount * 10) - 10
			if ($emergencyPolicySequence -lt 0) {
				$emergencyPolicySequence = 0
			}
		}

		# If using prefix, capture the services and context profiles.
		If ($prefix) {
			$AllDestinationServices = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/services"
			$DestinationServices = $AllDestinationServices | Where-Object { $_.is_default -eq $false }
			$DestinationDefaultSvcIds = ($AllDestinationServices | Where-Object { $_.is_default -eq $true }).id
			$DestinationContextProfiles = (Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/context-profiles/") | Where-Object { $_._system_owned -match "False" }   
		}

		# Cycle through each Security Policy collected and create them at the destination site
		Foreach ($policy in $SourcePolicies) {
			
			$msg = "Working on Security Policy: $($policy.display_name)"
			# Suppress console output for skipped objects by default to reduce clutter
			# Write-Host $msg -ForegroundColor Green
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
			
			$policyName = $policy.display_name
			
			# Calculate max source modified time (policy + rules)
			$maxSourceTime = [long]$policy._last_modified_time
			$sourceRulesForPolicy = $SourceRules | Where-Object { $_.parent_path -eq $policy.path }
			foreach ($r in $sourceRulesForPolicy) {
				if ([long]$r._last_modified_time -gt $maxSourceTime) {
					$maxSourceTime = [long]$r._last_modified_time
				}
			}
			$policy | Add-Member -MemberType NoteProperty -Name _last_modified_time -Value $maxSourceTime -Force

			$existingDestPolicy = $DestinationPolicies | Where-Object { $_.id -eq ($prefix + $policy.id) }

			if ($existingDestPolicy) {
				# Check if any dest rule was manually modified
				$destManualModified = $false
				if ($existingDestPolicy._last_modified_user -ne $DestinationUsername) {
					$destManualModified = $true
				}
				$destRulesForPolicy = $DestinationRules | Where-Object { $_.parent_path -eq $existingDestPolicy.path }
				foreach ($r in $destRulesForPolicy) {
					if ($r._last_modified_user -ne $DestinationUsername) {
						$destManualModified = $true
					}
				}
				if ($destManualModified) {
					$existingDestPolicy | Add-Member -MemberType NoteProperty -Name _last_modified_user -Value "ManualUser" -Force
				}

				$driftState = Test-ObjectDrift -SourceObject $policy -DestinationObject $existingDestPolicy -DestinationUsername $DestinationUsername
				
				$sourceModifiedStr = if ($policy._last_modified_time) { (Get-Date "1970-01-01T00:00:00Z").AddMilliseconds([long]$policy._last_modified_time).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") } else { "Unknown" }
				$destModifiedStr = if ($existingDestPolicy._last_modified_time) { (Get-Date "1970-01-01T00:00:00Z").AddMilliseconds([long]$existingDestPolicy._last_modified_time).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") } else { "Unknown" }
				$lastSyncTag = $existingDestPolicy.tags | Where-Object { $_.scope -eq "Migrator-LastSync" }
				$lastSyncStr = if ($lastSyncTag) { (Get-Date "1970-01-01T00:00:00Z").AddMilliseconds([long]$lastSyncTag.tag).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") } else { "Never" }
				
				if ($driftState.DestinationDrift) {
					# Modified at the destination (possibly at the source too): report once and skip so manual destination changes are never overwritten.
					if ($driftState.SourceDrift) {
						$driftWhere = "source and destination"
						$driftStatus = "Drift Detected (Source and Destination Modified)"
						$driftResultStatus = 'Drift - Source & Destination Modified'
						$driftDetail = 'Modified at both the source (since the last sync) and manually at the destination. The policy was skipped so neither change is overwritten; reconcile manually.'
					}
					else {
						$driftWhere = "destination"
						$driftStatus = "Drift Detected (Destination Modified)"
						$driftResultStatus = 'Drift - Destination Modified'
						$driftDetail = 'Modified manually at the destination after it was migrated.'
					}
					$warnMsg = "Drift detected for Security Policy '$policyName' (modified at $driftWhere). Skipped. (Manual Update Required)"
					Write-Host $warnMsg -ForegroundColor Yellow
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $warnMsg)
					Add-MigrationResult -ObjectType 'Security Policy' -SourceName $policyName -DestinationName $($existingDestPolicy.display_name) -Status $driftResultStatus -Detail $driftDetail -SourceModified $sourceModifiedStr -DestinationModified $destModifiedStr -LastSync $lastSyncStr
					
					$csvObj = [PSCustomObject]@{
						SourceName = $policyName
						DestinationName = $existingDestPolicy.display_name
						ObjectType = "SecurityPolicy"
						Status = $driftStatus
						SourceLastModified = $sourceModifiedStr
						DestinationLastModified = $destModifiedStr
						DestinationLastSync = $lastSyncStr
						Timestamp = (Get-Date).ToString()
					}
					$exportsuceeds = $false
					Do {
						Try {
							$csvObj | Export-Csv -Path $DriftReportOutput -Append -NoTypeInformation
							$exportsuceeds = $true
						}
						Catch [System.IO.IOException] {
							Write-Host "Error! The `$DriftReportOutput file is open. Please close the file. Hit enter to resume the script AFTER the file is closed." -ForegroundColor Yellow
							Read-Host 
						}
						Catch {
							Write-Host "An error occurred while attempting to write to `$DriftReportOutput. Resolve this issue before continuing." -ForegroundColor Red
							Read-Host 
						}
					} Until ($exportsuceeds -eq $true)
					continue
				}

				if (-not $driftState.SourceDrift) {
					Add-MigrationResult -ObjectType 'Security Policy' -SourceName $policyName -DestinationName $($existingDestPolicy.display_name) -Status 'Up To Date' -Detail 'Destination matches the source (no changes since last sync).' -SourceModified $sourceModifiedStr -DestinationModified $destModifiedStr -LastSync $lastSyncStr
					continue
				}
				
				if ($SyncMode -eq 'ReportOnly') {
					$msg = "Drift detected for Security Policy '$policyName' (modified at source). (Manual Update Required)"
					Write-Host $msg -ForegroundColor Cyan
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
						Add-MigrationResult -ObjectType 'Security Policy' -SourceName $policyName -DestinationName $($existingDestPolicy.display_name) -Status 'Drift - Source Modified' -Detail ('Modified at the source since the last sync; SyncMode is ReportOnly so the destination was not updated.' + $(if ($lastSyncStr -eq 'Never') { ' This object was not created by the Migrator (no Migrator-LastSync tag).' } else { '' })) -SourceModified $sourceModifiedStr -DestinationModified $destModifiedStr -LastSync $lastSyncStr
					
					$csvObj = [PSCustomObject]@{
						SourceName = $policyName
						DestinationName = $existingDestPolicy.display_name
						ObjectType = "SecurityPolicy"
						Status = "Drift Detected (Source Modified)"
						SourceLastModified = $sourceModifiedStr
						DestinationLastModified = $destModifiedStr
						DestinationLastSync = $lastSyncStr
						Timestamp = (Get-Date).ToString()
					}
					$exportsuceeds = $false
					Do {
						Try {
							$csvObj | Export-Csv -Path $DriftReportOutput -Append -NoTypeInformation
							$exportsuceeds = $true
						}
						Catch [System.IO.IOException] {
							Write-Host "Error! The `$DriftReportOutput file is open. Please close the file. Hit enter to resume the script AFTER the file is closed." -ForegroundColor Yellow
							Read-Host 
						}
						Catch {
							Write-Host "An error occurred while attempting to write to `$DriftReportOutput. Resolve this issue before continuing." -ForegroundColor Red
							Read-Host 
						}
					} Until ($exportsuceeds -eq $true)
					continue
				}
				
				$msg = "Drift detected for Security Policy '$policyName' (modified at source). Syncing changes..."
				Write-Host $msg -ForegroundColor Cyan
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
			}
			else {
				$msg = "Cloning Security Policy '$policyName'..."
				Write-Host $msg -ForegroundColor Green
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
			}
			
			$rulesArray = @()
			$tags = @()
			
			### Increment the sequence number by 10 to ensure it gets appended to the bottom without exceeding the 999,999 limit ##
			if (($script:DestMode -eq 'project' -or $DestinationGlobal) -and $policy.category -eq 'Emergency') {
				$emergencyPolicySequence = $emergencyPolicySequence + 10
				$policy.sequence_number = [int]$emergencyPolicySequence
			} else {
				$lastPolicySequence = $lastPolicySequence + 10
				$policy.sequence_number = [int]$lastPolicySequence
			}
			###############
			
			# Modify domain of groups referenced in the Policy scope in case it is different. Add prefix if applicable.
			Foreach ($d in $DomainMap) {
				$policy.scope = Update-DstGroupRefs -Refs $policy.scope -SrcDomainId $d.SourceDomainID -DstDomainId $d.DestinationDomainID
			}
            
			$policy.display_name = $prefix + $policy.display_name
			$policy.id = $prefix + $policy.id

			# Find rules that apply to this security policy and add them to the 'Rules' property
			$SourceRules | Where-Object { $_.parent_path -eq $policy.path } | Select-Object -ExcludeProperty parent_path, _last_modified_time, _last_modified_user | % { $rulesArray += $_ }
			
			# Modify domain of groups referenced in this rule in case it is different.
			$i = 0
			Foreach ($rule in $rulesArray) {

				Foreach ($d in $DomainMap) {
					
					$rulesArray[$i].destination_groups = Update-DstGroupRefs -Refs $rule.destination_groups -SrcDomainId $D.SourceDomainID -DstDomainId $D.DestinationDomainID
					$rulesArray[$i].scope = Update-DstGroupRefs -Refs $rule.scope              -SrcDomainId $D.SourceDomainID -DstDomainId $D.DestinationDomainID
					$rulesArray[$i].source_groups = Update-DstGroupRefs -Refs $rule.source_groups      -SrcDomainId $D.SourceDomainID -DstDomainId $D.DestinationDomainID
					$rulesArray[$i].disabled = $DisableRules
                    
				}
				$rulesArray[$i].profiles = @(($rule.profiles) -replace ("/.*infra/", "/$dstinfrapath/"))
				$rulesArray[$i].services = @(($rule.services) -replace ("/.*infra/", "/$dstinfrapath/"))

				# For project/VPC destinations, system-owned context profiles only exist at the global
				# /infra/context-profiles/ path. Correct any that were rewritten to the project scope above.
				if ($AllSrcProfilesSP -and ($script:DestMode -eq 'project' -or $script:DestMode -eq 'vpc')) {
					$profileIdx = 0
					foreach ($profilePath in $rulesArray[$i].profiles) {
						$profileId = $profilePath.split("/")[-1]
						$srcProfile = $AllSrcProfilesSP | Where-Object { $_.id -ceq $profileId }
						if ($srcProfile -and ($srcProfile._system_owned -match 'True')) {
							$rulesArray[$i].profiles[$profileIdx] = "/infra/context-profiles/$profileId"
						}
						$profileIdx++
					}
				}

				# For project/VPC destinations, system-owned services only exist at the global
				# /infra/services/ path. Correct any that were rewritten to the project scope above.
				if ($AllSourceSvcsSP -and ($script:DestMode -eq 'project' -or $script:DestMode -eq 'vpc')) {
					$svcIdx = 0
					foreach ($svcPath in $rulesArray[$i].services) {
						$svcId = $svcPath.split("/")[-1]
						$srcSvc = $AllSourceSvcsSP | Where-Object { $_.id -ceq $svcId }
						if ($srcSvc -and ($srcSvc._system_owned -match 'True')) {
							$rulesArray[$i].services[$svcIdx] = Get-SystemServiceRefPath -Id $svcId
						}
						$svcIdx++
					}
				}

				If ($prefix) {
					$serviceCount = 0
					$profileCount = 0
					Foreach ($service in $rulesArray[$i].services) {
						$serviceId = $service.split("/")
						# Only prefix user-created (non-default) services; default and system-owned
						# services are referenced via their canonical path and must not be prefixed.
						$isSystemOwned = $false
						if ($AllSourceSvcsSP) {
							$srcSvc = $AllSourceSvcsSP | Where-Object { $_.id -ceq $serviceId[-1] }
							if ($srcSvc -and ($srcSvc._system_owned -match 'True')) {
								$isSystemOwned = $true
							}
						}

						if (-not $isSystemOwned -and -not ($DestinationDefaultSvcIds -contains $serviceId[-1]) -and
							($DestinationServices.id -contains ($prefix + $serviceId[-1]))) {
							$rulesArray[$i].services[$serviceCount] = $service.trim($serviceId[-1]) + $prefix + $serviceId[-1]
						}
						$serviceCount++
					}
                    
					Foreach ($cprofile in $rulesArray[$i].profiles) {
						$profileId = $cprofile.split("/")
						$isSystemOwned = $false
						if ($AllSrcProfilesSP) {
							$srcProfile = $AllSrcProfilesSP | Where-Object { $_.id -ceq $profileId[-1] }
							if ($srcProfile -and ($srcProfile._system_owned -match 'True')) {
								$isSystemOwned = $true
							}
						}

						if (-not $isSystemOwned -and $DestinationContextProfiles.id -contains ($prefix + $($profileId[-1]))) {
							$rulesArray[$i].profiles[$profileCount] = $cprofile.trim($profileId[-1]) + $prefix + $profileId[-1]
						} 
						$profileCount++
					}
				}

				# VPC destinations do not support JUMP_TO_APPLICATION; replace with ALLOW.
				if ($script:DestMode -eq 'vpc' -and $rulesArray[$i].action -eq 'JUMP_TO_APPLICATION') {
					$msg = "VPC destination: overriding action 'JUMP_TO_APPLICATION' -> 'ALLOW' for rule '$($rulesArray[$i].display_name)' in policy '$($policy.display_name)'"
					Write-Host $msg -ForegroundColor Yellow
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
				Add-MigrationNote -Severity Warning -ObjectType 'Security Policy' -Name $policyName -Message $msg
					$rulesArray[$i] | Add-Member -MemberType NoteProperty -Name action -Value 'ALLOW' -Force
				}

				$i++
			}
		
			if ($Prefix) {
				$temp = "" | Select-Object scope, tag
				$temp.scope = "Mig-Source"
				$temp.tag = $SourceNsxManager
				$tags += $temp

				$temp = "" | Select-Object scope, tag
				$temp.scope = "Mig-Prefix"
				$temp.tag = $prefix
				$tags += $temp
			}

			if ($policy.tags) {
				$tags += $policy.tags
			}
			
			# Add Migrator-LastSync tag
			$syncTag = New-Object psobject -Property @{
				scope = "Migrator-LastSync"
				tag = $policy._last_modified_time.ToString()
			}
			# Remove any existing Migrator-LastSync tags before adding the new one
			$tags = @($tags | Where-Object { $_.scope -ne "Migrator-LastSync" })
			$tags += $syncTag

			if ($policy.tags) {
				$policy.tags = $tags
			}
			elseif ($tags) {
				$policy | Add-Member -MemberType NoteProperty -Name tags -Value $tags -Force
			}

			$policy | Add-Member -MemberType NoteProperty -Name "rules" -Value $rulesArray

			# PowerShell silently unwraps single-element arrays when assigning function return values to
			# PSObject properties. Re-enforce array types for every field the NSX API requires as String[].
			if ($null -ne $policy.scope) {
				$policy | Add-Member -MemberType NoteProperty -Name scope -Value ([array]@($policy.scope)) -Force
			}
			for ($ri = 0; $ri -lt $rulesArray.Count; $ri++) {
				if ($null -ne $rulesArray[$ri].destination_groups) {
					$rulesArray[$ri] | Add-Member -MemberType NoteProperty -Name destination_groups -Value ([array]@($rulesArray[$ri].destination_groups)) -Force
				}
				if ($null -ne $rulesArray[$ri].source_groups) {
					$rulesArray[$ri] | Add-Member -MemberType NoteProperty -Name source_groups    -Value ([array]@($rulesArray[$ri].source_groups))    -Force
				}
				if ($null -ne $rulesArray[$ri].scope) {
					$rulesArray[$ri] | Add-Member -MemberType NoteProperty -Name scope            -Value ([array]@($rulesArray[$ri].scope))            -Force
				}
				if ($null -ne $rulesArray[$ri].services) {
					$rulesArray[$ri] | Add-Member -MemberType NoteProperty -Name services         -Value ([array]@($rulesArray[$ri].services))         -Force
				}
				if ($null -ne $rulesArray[$ri].profiles) {
					$rulesArray[$ri] | Add-Member -MemberType NoteProperty -Name profiles         -Value ([array]@($rulesArray[$ri].profiles))         -Force
				}
			}

			# Project/Global Manager destinations do not support the "Emergency" category; override to "Infrastructure"
			if (($script:DestMode -eq 'project' -or $DestinationGlobal) -and $policy.category -eq 'Emergency') {
				$msg = "Project/Global Manager destination: overriding category 'Emergency' -> 'Infrastructure' for policy '$($policy.display_name)'"
				Write-Host $msg -ForegroundColor Yellow
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
				Add-MigrationNote -Severity Warning -ObjectType 'Security Policy' -Name $policyName -Message $msg
				$policy | Add-Member -MemberType NoteProperty -Name category -Value 'Infrastructure' -Force
			}

			# VPC security-policies only support the "Application" category; override the source value.
			if ($script:DestMode -eq 'vpc' -and $policy.category -ne 'Application') {
				$msg = "VPC destination: overriding category '$($policy.category)' -> 'Application' for policy '$($policy.display_name)'"
				Write-Host $msg -ForegroundColor Yellow
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
				Add-MigrationNote -Severity Warning -ObjectType 'Security Policy' -Name $policyName -Message $msg
				$policy | Add-Member -MemberType NoteProperty -Name category -Value 'Application' -Force
			}

			$json = $policy | Select-Object -ExcludeProperty path, _last_modified_time, _last_modified_user, _create_user, _create_time, _revision, _protection, _system_owned, overridden, marked_for_delete, owner_id, realization_id, unique_id, parent_path, relative_path, remote_path, connectivity_strategy, default_rule_id, internal_sequence_number, is_default, lock_modified_by, lock_modified_time, logging_enabled, origin_site_id, rule_count, target_type, resource_type | ConvertTo-Json -Depth 10

			Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $Domain.DestinationDomainID -ObjectType 'securitypolicy')/security-policies/$($policy.id)" -Body $json
			$policyDetail = "$($rulesArray.Count) rule(s)."
			Add-PatchResult -ObjectType 'Security Policy' -SourceName $policyName -DestinationName $policy.display_name -Existing ([bool]$existingDestPolicy) -Detail $policyDetail
			if (-not $script:LastRequestFailed) {
				$ruleStatus = if ($existingDestPolicy) { 'Updated' } else { 'Created' }
				foreach ($copiedRule in $rulesArray) {
					$ruleState = if ($copiedRule.disabled) { 'disabled' } else { 'enabled' }
					Add-MigrationResult -ObjectType 'Rule' -SourceName "$policyName | $($copiedRule.display_name)" -DestinationName "$($policy.display_name) | $($copiedRule.display_name)" -Status $ruleStatus -Detail "Action: $($copiedRule.action); $ruleState at destination."
				}
			}
		}
	}
	
	$DestinationPolicies = @()
	$SourcePolicies = @()
	
	Foreach ($Domain in $DomainMap) {
	
		# Collect the latest Security Policy data after all copy operations are complete
		$DestinationPolicies += (Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $Domain.DestinationDomainID -ObjectType 'securitypolicy')/security-policies") | Where-Object { $_.is_default -match "False" -and $_._system_owned -match "False" }
		$SourcePolicies += (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$($Domain.SourceDomainID)/security-policies") | Where-Object { $_.is_default -match "False" -and $_._system_owned -match "False" } | Where-Object { $DestinationPolicies.id -cnotcontains ($prefix + $_.id) -and (-not $policyFilterOn -or $policyFilter -ccontains $_.path) }
		
	}
	# If any Security Policies remain that have not been successfully copied then print them to screen and create a log entry
	If ($SourcePolicies) {
		$msg = "In summary, the following Security Policies could not been copied:"
		Write-Host $msg -ForegroundColor Yellow
		Write-Host
		$SourcePolicies.display_name
		Write-Host
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		Add-Content -Path $LogFileOutput -Value $SourcePolicies.display_name
	}
	
	Write-Host "Copying Security Policies Completed..." -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Copying Security Policies Completed...")
}

# Apply VM Tags

Function Invoke-ApplyVMTags {
	# This function requires a csv report that contains the VM display_name and associated tags (comma delimited, in the format of "Scope|Tag, Scope|Tag", etc.)

	$msg = "Checking all VMs in the VM report and applying Tags if they are missing..."
	Write-Host $msg -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
	
	$vmlist = @()
	$LMs = @()
	If ($DestinationGlobal) {
		$LMs = Invoke-GetLM
		Foreach ($LM in $LMs) {
			$msg = "Collecting VM inventory from $($LM.LM)..."
			Write-Host $msg -ForegroundColor Green
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
			$vmlist += (Invoke-NSXRequest -Method 'GET' -NsxManager $LM.LM -Username $LM.Username -Password $LM.Password -Uri "/policy/api/v1/search/query?query=resource_type:VirtualMachine") | Select-Object display_name, external_id, tags, @{N = 'LM'; E = { $LM.LM } }, @{N = 'LMUsername'; E = { $LM.Username } }, @{N = 'LMPassword'; E = { $LM.Password } }
		}
	}
	Else {
		$vmlist = (Invoke-NSXRequest -Method 'GET' -Uri "/$dstapipath/api/v1/search/query?query=resource_type:virtualmachine" -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword) | Select-Object display_name, external_id, tags
	}
	
	If (!($VMTagInput)) {
		Do {
			Write-Host "VMTagFile was not provided or could not be found. This is the VM csv report that the Discovery phase creates, which must be provided in order to proceed with applying VM tags." ForegroundColor Yellow
			Write-Host
			$VMTagInput = Read-Host "Please enter the full file location"
			$VMTagInputExists = Test-Path $VMTagInput 
		} Until ($VMTagInputExists)
	}
	
	Try {
		$VMsAndTags = Import-csv $VMTagInput -ErrorAction Stop
	}
 Catch {
		Write-Host "Error while importing the CSV file. Please confirm the file provided is valid." ForegroundColor Red
		Start-Sleep -Seconds 5
		return 
	}
	
	# Cycle through each VM that was imported from CSV
	Foreach ($vm in $VMsAndTags) {
		$tags = $vm.tags.split(",").trim()
		# Continue only if the VM has tags associated
		If ($tags) {
			$migratedVM = $vmlist | Where-Object { $_.display_name -eq $vm.display_name }
			If ($migratedVM.count -gt 1) {
				$msg = "Warning - There may be more than one VM with the display_name $vm.display_name. Please confirm these VMs have the correct tags assigned manually."
				Write-Host $msg -ForegroundColor Yellow
				Write-Output $migratedVM | Format-Table
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
				Add-Content -Path $LogFileOutput -Value $migratedVM
			}
			# If the VM is found in the destination NSX inventory (has been migrated), then proceed to apply tags
			If ($migratedVM) {
				
				$tagArray = @()
				Foreach ($tag in $tags) {
					# Check if this tag is already applied to the VM
					$TagExists = $migratedVM[0].tags | Where-Object { ($_.scope -eq $tag.split("|")[0]) -and ($_.tag -eq $tag.split("|")[1]) }
					If (!($TagExists)) {
						$tmpCriteria = New-Object psobject -Property @{
							scope = $tag.split("|")[0]
							tag   = $tag.split("|")[1]
						}
						$tagArray += $tmpCriteria
					}
				}
				# If there are any tags that haven't been applied, proceed to apply those tags
				If ($tagArray) {
					
					$msg = "Applying the following tags to $($migratedVM.display_name):"
					Write-Host $msg -ForegroundColor Green
					Write-Output $tagArray | Format-Table
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
					Add-Content -Path $LogFileOutput -Value $tagArray
					
					
					$json = New-Object psobject -Property @{
						external_id = $migratedVM.external_id
						tags        = $tagArray
					} | ConvertTo-Json -Depth 5
					
					
					If ($DestinationGlobal -and $migratedVM[0].LM) {
						Invoke-NSXRequest -Method 'POST' -Uri "/api/v1/fabric/virtual-machines?action=add_tags" -NsxManager $migratedVM[0].LM -Username $migratedVM[0].LMUsername -Password $migratedVM[0].LMPassword -Body $json
					}
					Else {
						Invoke-NSXRequest -Method 'POST' -Uri "/api/v1/fabric/virtual-machines?action=add_tags" -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Body $json
					}
				}
			}
		}
		
	}
	
	$untaggedVMs = @()
	If ($DestinationGlobal) {
		Foreach ($LM in $LMs) {
			$untaggedVMs += (Invoke-NSXRequest -Method 'GET' -NsxManager $LM.LM -Username $LM.Username -Password $LM.Password -Uri "/policy/api/v1/search/query?query=resource_type:VirtualMachine") | Where-Object { !($_.tags) } | Select-Object display_name, external_id
		}
	}
	Else {
		$untaggedVMs = (Invoke-NSXRequest -Method 'GET' -Uri "/$dstapipath/api/v1/search/query?query=resource_type:virtualmachine" -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword) | Where-Object { !($_.tags) } | Select-Object display_name, external_id
	}

	If ($untaggedVMs) {
		$msg = "The following VMs do not have any Tags assigned. Please confirm this is expected."
		Write-Output $untaggedVMs | Format-Table
		Write-Host $msg -ForegroundColor Yellow
		Write-Host
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		Add-Content -Path $LogFileOutput -Value $untaggedVMs
	}
	
	Write-Host "Applying Tags Completed..." -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Applying Tags Completed...")
}

# Prompt for NSX Local Managers

Function Invoke-GetLM {

	Clear-Host
	$msg = "Global NSX Manager detected!`n`nRetrieving Local Managers (LM) from Global Manager..."
	Write-Host $msg -ForegroundColor Green
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
	$LocalManagers = @()

	$sites = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/sites"

	foreach ($site in $sites) {
		foreach ($connInfo in $site.site_connection_info) {
			$PromptLM = $connInfo.fqdn
			if ($PromptLM) {
				Write-Host "`nFound Local Manager: $PromptLM" -ForegroundColor Cyan
				$PromptUser = Read-Host "Enter Username for $PromptLM (Leave blank to use same credentials as Global Manager)"
				If ($PromptUser) {
					$PromptPass = Read-Host -AsSecureString -Prompt "Enter Password for $PromptLM"
					$PromptPass = ConvertFrom-SecureString $PromptPass -AsPlainText
				}
				Else {
					$PromptUser = $DestinationUsername
					$PromptPass = $DestinationPassword
				}
				
				$tmpCriteria = New-Object psobject -Property @{
					LM       = $PromptLM
					Username = $PromptUser 
					Password = $PromptPass
				}
				$LocalManagers += $tmpCriteria
			}
		}
	}

	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + ($LocalManagers | Select-Object LM, Username))	
	Return $LocalManagers
}

# NSX Source <-> Destination Domain mapping

Function Invoke-BuildDomainMap {
	
	Do {
		$msg = "Collecting NSX Domains..."
		Write-Host $msg -ForegroundColor Green
		Write-Host
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		$Global:DomainMap = @()
		$SourceDomainList = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/domains/")
		$DestinationDomainList = (Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/domains")
		
		Write-Host "Source NSX Domains:" -ForegroundColor Green
		Write-Host $($SourceDomainList.id) -Separator "`n"  -ForegroundColor DarkYellow
		Write-Host
		Write-Host "Destination NSX Domains:" -ForegroundColor Green
		Write-Host $($DestinationDomainList.id) -Separator "`n" -ForegroundColor DarkYellow
		Write-Host
		Foreach ($domain in $SourceDomainList) {
			Write-Host "Enter the Destination Domain for the objects located in Source Domain called " -nonewline
			Write-Host "$($domain.id)" -ForegroundColor DarkYellow -nonewline
			Write-Host ": " -nonewline
			$response = Read-Host
			$tmpCriteria = New-Object psobject -Property @{
				SourceDomainID      = $domain.id
				DestinationDomainID = $response 
			}
			$Global:DomainMap += $tmpCriteria
		}
		Write-Host
		Write-Host "Source Domain -> Destination Domain" -Foregroundcolor Green
		$Global:DomainMap | % { 
			Write-Host "$($_.SourceDomainID)" -ForegroundColor DarkYellow -NoNewline
			Write-Host " -> " -ForegroundColor Green -NoNewline
			Write-Host "$($_.DestinationDomainID)" -ForegroundColor DarkYellow
		}
		Write-Host
		$proceed = Read-Host "Is the Domain mapping above correct? [Y/N]"	
		Write-Host
	} Until ($proceed -match "y")
}

# Add static group members

Function Invoke-AddGroupMembers {
	$LmVms = @()
	If ($DestinationGlobal) {
		$LMs = Invoke-GetLM
		Foreach ($LM in $LMs) {
			$msg = "Collecting VM inventory from $($LM.LM)..."
			Write-Host $msg -ForegroundColor Green
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
			$LmVms += (Invoke-NSXRequest -Method 'GET' -NsxManager $LM.LM -Username $LM.Username -Password $LM.Password  -Uri "/policy/api/v1/search/query?query=resource_type:VirtualMachine") | Select-Object display_name, external_id, resource_type
		}
	}
	
	$msg = "Checking if there are any static members to add to existing Groups..."
	Write-Host $msg -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
	
	$GrpMemberImport = Import-Csv $GrpMemberOutput 
	
	Foreach ($domain in $DomainMap) {
		
		# Cycle through each group in the CSV
		Foreach ($group in ($GrpMemberImport | Sort-Object -Unique groupid | Where-Object { $_.domain -eq $domain.SourceDomainID } | Select-Object groupname, groupid)) {
			$group.groupid = $prefix + $group.groupid
			$group.groupname = $prefix + $group.groupname

			# Find the new group and put it into a variable
			$newGroup = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $Domain.DestinationDomainID)/groups/$($group.groupid)"

			# Cycle through each Member Type (such as Virtual Machine)
			Foreach ($memberType in ($GrpMemberImport | Where-Object { ($prefix + $_.groupid) -eq $group.groupid } | Select-Object -Unique member_type)) {
				$members = $GrpMemberImport | Where-Object { ($prefix + $_.groupid) -eq $group.groupid -and $_.member_type -eq $memberType.member_type -and $_.display_name -ne $null -and $_.display_name -ne "" } | Sort-Object -Unique ID

				# Check if an existing expression of this member type already exists
				$expressionExists = $newGroup.expression | Where-Object { $_.resource_type -eq "ExternalIDExpression" -and $_.member_type -eq $memberType.member_type }
				$externalIdArray = @()
				
				# Cycle through each member found in the CSV for this group
				Foreach ($member in $members) {
					
					# Find the new member in the inventory and put it into a variable. We need this to obtain the external ID.
					
					If ($LmVms) { 
						$activeMember = $LmVMs | Where-Object { $_.display_name -eq $member.display_name }
					}
					Else {
						$activeMember = (Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/search/query?query=display_name:$($member.display_name) AND resource_type:$($memberType.member_type)") | Select-Object display_name, external_id, resource_type
					}
				
					# Only add the external ID to an array if there is only 1 object found. Continue if no object found (not migrated) or log an error if multiple objects with the same name exist.
					
					If ($activeMember.count -eq 1) {
						If ($expressionExists.external_ids -notcontains $activeMember.external_id -and $activeMember.external_id -ne $null ) {	
							$externalIdArray += $activeMember
						}
					}
					Elseif (!($activeMember)) {
						Continue
					}
					Else {
						$msg = "There appears to be more than one $($memberType.member_type) with the name $($member.display_name). This script is unable to distinguish between these resources. You must manually add these to their applicable groups."
						Write-Host $msg -ForegroundColor Yellow
						Write-Output $activeMember | Select-Object display_name, id, resource_type | Format-Table
						Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
						Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + ($activeMember | Format-Table))
					}
				}
				
				# Only continue if the externalIdArray contains external IDs
				If ($externalIdArray) {
					
					$msg = "Adding $($memberType.member_type) objects to $($group.groupname)."
					Write-Host $msg -ForegroundColor Green
					$externalIdArray | Select-Object display_name, external_id | Format-Table
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
					Add-Content -Path $LogFileOutput -Value $externalIdArray
					
					# If the expression already exists, use POST to add additional members. 
					If ($expressionExists) {
						
						$expressionPush = New-Object psobject -Property @{
						 members = @($externalIdArray.external_id)
						}
						
						$json = $expressionPush | ConvertTo-Json -Depth 5
						
						Invoke-NSXRequest -Method 'POST' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $Domain.DestinationDomainID)/groups/$($group.groupid)/external-id-expressions/$($expressionExists.id)?action=add" -Body $json
					
						# If the expression doesn't exist, use PATCH to create the expression with the members
					}
					Else {
						
						$expressionPush = New-Object psobject -Property @{
						 member_type   = $member.member_type
						 resource_type = "ExternalIDExpression"
						 external_ids  = @($externalIdArray.external_id)
						}
						
						$json = $expressionPush | ConvertTo-Json -Depth 5

						Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $Domain.DestinationDomainID)/groups/$($group.groupid)/external-id-expressions/$($($group.groupid) + "-" + $($member.member_type))" -Body $json
					}
				}
			}
			
		}
		
	}
	Write-Host "Adding Static Group Members Completed..." -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Adding Static Group Members Completed...")
	
}

# Get Security Group Members

Function Invoke-GetGrpStaticMembers {
	Write-Host "Checking Groups for static members..." -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Checking Groups for static members...")
	
	# Import existing groups file
	Try {
		$GrpMemberImport = Import-Csv $GrpMemberOutput
	}
 Catch {
		$GrpMemberImport = $null
	} 

	#create vmmember array to track objects (VMs, Segments, Ports, etc) that are static members of a group
	$AllObjectMembers = @()
	If (-not $SourceGlobal) {
		$SourceVIFs = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/search/query?query=resource_type:VirtualNetworkInterface")
		$SourceVMs = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/search/query?query=resource_type:VirtualMachine")
	}
	
	Foreach ($domain in $DomainMap) {
		
		#$DestinationGroups = ((Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/domains/$($Domain.DestinationDomainID)/groups") | Where-Object { $_._system_owned -match 'False' })
		$SourceGroups = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$($Domain.SourceDomainID)/groups") | Where-Object { $_._system_owned -match 'False' -and $_._create_user -notmatch "system" } | Sort-Object { $_.expression.resource_type }
  
		# Cycle through each group that has not already been created at the destination
		Foreach ($group in $SourceGroups) {
			
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + "Working on $($group.display_name)")

			Foreach ($item in ($group.expression | Where-Object { $_.resource_type -eq "ExternalIDExpression" })) {

				$globalgrpvms = @()
				$exportsuceeds = $false
				if ($SourceGlobal) {
					$epplist = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/realized-state/realized-entities?intent_path=$($group.path)").enforcement_point_path
					Foreach ($epp in $epplist) {
						$globalgrpvms += (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$($Domain.SourceDomainID)/groups/$($group.id)/members/virtual-machines?enforcement_point_path=$epp")
					}
				} 
				Foreach ($object in $item.external_ids) {
					$foundObject = $null
					if ($SourceGlobal) {
						$foundObject = $globalgrpvms | Where-Object { $_.id -eq $object }
					}
					else {
						if ($item.member_type -eq "VirtualNetworkInterface") {
							$msg = "Warning! The group $($group.display_name) has a Virtual Machine NIC as a static member. This script does not fully support re-applying NIC members at the destination, only VM objects."
							Write-Host
							Write-Host $msg -ForegroundColor Red
							Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
							start-sleep -seconds 1
							$foundObject = $SourceVIFs | Where-Object { $_.external_id -eq $object }
						}
						if ($item.member_type -eq "VirtualMachine") {
							$foundObject = $SourceVMs | Where-Object { $_.external_id -eq $object }
						}
					}
					if (!($foundObject)) {
						$foundObject = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/search/query?query=external_id:$object") 
					}
					$tmpCriteria = New-Object psobject -Property @{
						member_type  = $item.member_type
						display_name = $foundObject.display_name
						ID           = $object
						groupname    = $group.display_name
						groupid      = $group.id
						domain       = $domain.SourceDomainID
					}

					$foundExported = $GrpMemberImport | Where-Object { $_.id -eq $object -and $_.groupid -eq $group.id }
					if (-not $foundExported) {
		
						Do {
							Try {
						
								$tmpCriteria | Export-CSV $GrpMemberOutput -Append
								$exportsuceeds = $true
							}
							Catch [System.IO.IOException] {
								Write-Host "Error! The $GrpMemberOutput file is open. Please close the file. Hit enter to resume the script AFTER the file is closed." -ForegroundColor Yellow
								Read-Host 
							}
							Catch {
								Write-Host "An error occurred while attempting to write to $GrpMemberOutput. Resolve this issue before continuing." -ForegroundColor Red
								Read-Host 
							}
						} Until ($exportsuceeds)
					}
				}
			}
			
		}
	}

}

# ============================================================
# Effective IP helpers – IPv4 and IPv6 via System.Numerics.BigInteger
# ============================================================

# Convert an IP address string to a BigInteger (big-endian, unsigned).
Function ConvertTo-IpBigInt {
	param([string]$IpString)
	try {
		$bytes = [System.Net.IPAddress]::Parse($IpString.Trim()).GetAddressBytes()
		# GetAddressBytes() is big-endian; BigInteger constructor is little-endian.
		[Array]::Reverse($bytes)
		# Append 0x00 to force unsigned (positive) interpretation.
		$bytes += [byte]0x00
		return [System.Numerics.BigInteger]::new($bytes)
	}
	catch { return $null }
}

# Return $true if $EffectiveIP is already covered by any entry in $StaticIpList.
# Entries may be single IPs, CIDR blocks (10.0.0.0/24), or dash ranges (10.0.0.1-10.0.0.10).
Function Test-IpWithinStaticMember {
	param(
		[string]$EffectiveIP,
		[string[]]$StaticIpList
	)

	$effTrimmed = $EffectiveIP.Trim()

	# Step 1: exact string match — covers CIDRs and ranges that appear verbatim in the static list.
	# This is the primary check for groups whose IPAddressExpression already contains the same
	# CIDR or range that the effective-IPs API returns.
	foreach ($entry in $StaticIpList) {
		if ([string]::IsNullOrWhiteSpace($entry)) { continue }
		if ($effTrimmed -eq $entry.Trim()) { return $true }
	}

	# Step 2: for a host-IP effective entry, do numeric containment checks.
	$effBig = ConvertTo-IpBigInt -IpString $effTrimmed
	if ($null -ne $effBig) {
		foreach ($entry in $StaticIpList) {
			if ([string]::IsNullOrWhiteSpace($entry)) { continue }
			$entry = $entry.Trim()
			if ($entry -match '/') {
				if ($entry -match '^(.+)/(\d+)$') {
					$netBig = ConvertTo-IpBigInt -IpString $Matches[1]
					$prefixLen = [int]$Matches[2]
					if ($null -eq $netBig) { continue }
					$isIPv6 = $Matches[1].Contains(':')
					$totalBits = if ($isIPv6) { 128 } else { 32 }
					$hostBits = $totalBits - $prefixLen
					if ($hostBits -lt 0) { continue }
					$hostSize = [System.Numerics.BigInteger]::Pow(2, [int]$hostBits)
					$networkBase = [System.Numerics.BigInteger]::Multiply(
						[System.Numerics.BigInteger]::Divide($netBig, $hostSize), $hostSize)
					if ($effBig -ge $networkBase -and $effBig -le ($networkBase + $hostSize - 1)) { return $true }
				}
			}
			elseif ($entry -match '-') {
				$parts = $entry -split '-', 2
				$startBig = ConvertTo-IpBigInt -IpString $parts[0].Trim()
				$endBig = ConvertTo-IpBigInt -IpString $parts[1].Trim()
				if ($null -ne $startBig -and $null -ne $endBig -and
					$effBig -ge $startBig -and $effBig -le $endBig) { return $true }
			}
			else {
				$singleBig = ConvertTo-IpBigInt -IpString $entry
				if ($null -ne $singleBig -and $effBig -eq $singleBig) { return $true }
			}
		}
		return $false
	}

	# Step 3: effective IP is itself a CIDR or range (exact match already tried in Step 1).
	# Check whether the effective CIDR / range is fully contained inside a wider static entry.
	if ($effTrimmed -match '^(.+)/(\d+)$') {
		$effNetStr = $Matches[1]
		$effPfxLen = [int]$Matches[2]
		$effNetBig = ConvertTo-IpBigInt -IpString $effNetStr
		if ($null -ne $effNetBig) {
			$isIPv6 = $effNetStr.Contains(':')
			$totalBits = if ($isIPv6) { 128 } else { 32 }
			$effHostBits = $totalBits - $effPfxLen
			if ($effHostBits -ge 0) {
				$effHostSize = [System.Numerics.BigInteger]::Pow(2, [int]$effHostBits)
				$effNetBase = [System.Numerics.BigInteger]::Multiply(
					[System.Numerics.BigInteger]::Divide($effNetBig, $effHostSize), $effHostSize)
				$effBroadcast = $effNetBase + $effHostSize - 1
				foreach ($entry in $StaticIpList) {
					if ([string]::IsNullOrWhiteSpace($entry)) { continue }
					$entry = $entry.Trim()
					if ($entry -match '^(.+)/(\d+)$') {
						$stNetBig = ConvertTo-IpBigInt -IpString $Matches[1]
						$stPfxLen = [int]$Matches[2]
						if ($null -eq $stNetBig) { continue }
						$stIsIPv6 = $Matches[1].Contains(':')
						$stTotalBits = if ($stIsIPv6) { 128 } else { 32 }
						$stHostBits = $stTotalBits - $stPfxLen
						if ($stHostBits -lt 0) { continue }
						$stHostSize = [System.Numerics.BigInteger]::Pow(2, [int]$stHostBits)
						$stNetBase = [System.Numerics.BigInteger]::Multiply(
							[System.Numerics.BigInteger]::Divide($stNetBig, $stHostSize), $stHostSize)
						$stBroadcast = $stNetBase + $stHostSize - 1
						if ($effNetBase -ge $stNetBase -and $effBroadcast -le $stBroadcast) { return $true }
					}
				}
			}
		}
	}
	elseif ($effTrimmed -match '-') {
		$effParts = $effTrimmed -split '-', 2
		$effStartBig = ConvertTo-IpBigInt -IpString $effParts[0].Trim()
		$effEndBig = ConvertTo-IpBigInt -IpString $effParts[1].Trim()
		if ($null -ne $effStartBig -and $null -ne $effEndBig) {
			foreach ($entry in $StaticIpList) {
				if ([string]::IsNullOrWhiteSpace($entry)) { continue }
				$entry = $entry.Trim()
				if ($entry -match '^(.+)/(\d+)$') {
					$stNetBig = ConvertTo-IpBigInt -IpString $Matches[1]
					$stPfxLen = [int]$Matches[2]
					if ($null -eq $stNetBig) { continue }
					$stIsIPv6 = $Matches[1].Contains(':')
					$stTotalBits = if ($stIsIPv6) { 128 } else { 32 }
					$stHostBits = $stTotalBits - $stPfxLen
					if ($stHostBits -lt 0) { continue }
					$stHostSize = [System.Numerics.BigInteger]::Pow(2, [int]$stHostBits)
					$stNetBase = [System.Numerics.BigInteger]::Multiply(
						[System.Numerics.BigInteger]::Divide($stNetBig, $stHostSize), $stHostSize)
					$stBroadcast = $stNetBase + $stHostSize - 1
					if ($effStartBig -ge $stNetBase -and $effEndBig -le $stBroadcast) { return $true }
				}
				elseif ($entry -match '-') {
					$stParts = $entry -split '-', 2
					$stStartBig = ConvertTo-IpBigInt -IpString $stParts[0].Trim()
					$stEndBig = ConvertTo-IpBigInt -IpString $stParts[1].Trim()
					if ($null -ne $stStartBig -and $null -ne $stEndBig -and
						$effStartBig -ge $stStartBig -and $effEndBig -le $stEndBig) { return $true }
				}
			}
		}
	}

	return $false
}

# Build a clean expression array suitable for inclusion in a group PATCH body.
# Strips all system-generated fields, keeping only the intent-bearing properties.
Function Build-CleanExpression {
	param($ExpressionArray)
	$result = @()
	foreach ($item in $ExpressionArray) {
		if ($null -eq $item) { continue }
		switch ($item.resource_type) {
			"ConjunctionOperator" {
				$result += [PSCustomObject]@{
					conjunction_operator = $item.conjunction_operator
					resource_type        = $item.resource_type
				}
			}
			"IPAddressExpression" {
				$result += [PSCustomObject]@{
					ip_addresses  = @($item.ip_addresses)
					resource_type = $item.resource_type
				}
			}
			"Condition" {
				$result += [PSCustomObject]@{
					member_type   = $item.member_type
					key           = $item.key
					operator      = $item.operator
					value         = $item.value
					resource_type = $item.resource_type
				}
			}
			"PathExpression" {
				$result += [PSCustomObject]@{
					paths         = @($item.paths)
					resource_type = $item.resource_type
				}
			}
			"ExternalIDExpression" {
				$result += [PSCustomObject]@{
					member_type   = $item.member_type
					external_ids  = @($item.external_ids)
					resource_type = $item.resource_type
				}
			}
			"MACAddressExpression" {
				$desc = if ($item.description) { $item.description } else { "" }
				$result += [PSCustomObject]@{
					description   = $desc
					display_name  = $item.display_name
					mac_addresses = @($item.mac_addresses)
					resource_type = $item.resource_type
				}
			}
			"GroupScopeExpression" {
				$desc = if ($item.description) { $item.description } else { "" }
				$result += [PSCustomObject]@{
					description   = $desc
					display_name  = $item.display_name
					scope_path    = $item.scope_path
					scope_type    = $item.scope_type
					resource_type = $item.resource_type
				}
			}
			"IdentityGroupExpression" {
				$desc = if ($item.description) { $item.description } else { "" }
				$result += [PSCustomObject]@{
					description     = $desc
					display_name    = $item.display_name
					identity_groups = $item.identity_groups
					resource_type   = $item.resource_type
				}
			}
			"NestedExpression" {
				$inner = Build-CleanExpression -ExpressionArray $item.expressions
				$result += [PSCustomObject]@{
					expressions   = $inner
					resource_type = $item.resource_type
				}
			}
			default { $result += $item }
		}
	}
	return $result
}

# Remove manifest IPs from a single group object's IPAddressExpression.
# Returns a PSCustomObject: { Changed, NewExpression, RemovedCount }.
Function Remove-ManifestIpsFromGroup {
	param(
		$Group,
		[string[]]$ManifestIps
	)
	$modifiedExpression = if ($Group.expression) { @($Group.expression) } else { @() }
	$newExpression = @()
	$removedCount = 0

	foreach ($item in $modifiedExpression) {
		if ($null -eq $item) { continue }
		if ($item.resource_type -eq "IPAddressExpression") {
			$existingIps = @($item.ip_addresses)
			$remaining = @($existingIps | Where-Object { $ManifestIps -notcontains $_ })
			$removed = $existingIps.Count - $remaining.Count
			if ($removed -gt 0) {
				$removedCount += $removed
				if ($remaining.Count -gt 0) {
					$newExpression += [PSCustomObject]@{ ip_addresses = $remaining; resource_type = "IPAddressExpression" }
				}
				# Empty IPAddressExpression is dropped intentionally
			}
			else {
				$newExpression += $item
			}
		}
		else {
			$newExpression += $item
		}
	}

	# Strip orphaned leading / trailing ConjunctionOperators left by the dropped expression
	if ($removedCount -gt 0) {
		while ($newExpression.Count -gt 0 -and $newExpression[$newExpression.Count - 1].resource_type -eq "ConjunctionOperator") {
			$newExpression = @($newExpression | Select-Object -First ($newExpression.Count - 1))
		}
		while ($newExpression.Count -gt 0 -and $newExpression[0].resource_type -eq "ConjunctionOperator") {
			$newExpression = @($newExpression | Select-Object -Skip 1)
		}
	}

	return [PSCustomObject]@{
		Changed       = ($removedCount -gt 0)
		NewExpression = $newExpression
		RemovedCount  = $removedCount
	}
}

Function Invoke-ExportTagReport {
	Write-Host "Collecting VM list and exporting Tag Report..." -Foregroundcolor Green
	$date = Get-Date -format "yyyyMMdd_HHmmss"
	$ReportFolder = "Reports"
	
	if (!(Test-Path -PathType Container $ReportFolder)) {
		New-Item -ItemType Directory -Path $ReportFolder | Out-Null
	}

	$rawVmList = Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/search/query?query=resource_type:virtualmachine"
	$vmlist = $rawVmList | Select-Object display_name, external_id, tags
	$i = 0
	Foreach ($vm in $vmlist) {
		$Tags = $null
		if ($vm.tags) {
			$TagAndScopeArray = @()
			Foreach ($tag in $vm.tags) {
				$TagAndScopeArray += $tag.scope + "|" + $tag.tag
			}
			$Tags = $TagAndScopeArray -join ", `n"
			$vmlist[$i].tags = $Tags
		}
		$i++
	}

	$vmlist | Export-Csv "$ReportFolder\VM-Tags_$date.csv" -NoTypeInformation 
	Write-Host "Tag Report Exported to $ReportFolder\VM-Tags_$date.csv" -Foregroundcolor Green
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] Exported Tag Report to $ReportFolder\VM-Tags_$date.csv")

	Write-Host "Collecting Segment Port list and exporting Segment Port Tag Report..." -Foregroundcolor Green
	$segmentPorts = Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/search/query?query=resource_type:SegmentPort"
	$vifs = Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/search/query?query=resource_type:VirtualNetworkInterface"

	$segmentPortReport = @()

	foreach ($sp in $segmentPorts) {
		if ($sp.tags) {
			$TagAndScopeArray = @()
			foreach ($tag in $sp.tags) {
				$TagAndScopeArray += $tag.scope + "|" + $tag.tag
			}
			$spTags = $TagAndScopeArray -join ", `n"
			
			$attachmentId = $sp.attachment.id
			
			if ($attachmentId) {
				$matchingVif = $vifs | Where-Object { $_.lport_attachment_id -eq $attachmentId }
				
				if ($matchingVif) {
					$macAddress = $matchingVif.mac_address
					$ownerVmId = $matchingVif.owner_vm_id
					$deviceName = $matchingVif.device_name
					
					$matchingVm = $rawVmList | Where-Object { $_.external_id -eq $ownerVmId }
					
					$vmName = ""
					$biosUuid = ""
					
					if ($matchingVm) {
						$vmName = $matchingVm.display_name
						if ($matchingVm.compute_ids) {
							$biosUuidEntry = $matchingVm.compute_ids | Where-Object { $_ -match "^biosUuid:" } | Select-Object -First 1
							if ($biosUuidEntry) {
								$biosUuid = $biosUuidEntry -replace "^biosUuid:",""
							}
						}
					}
					
					$segmentPortReport += [PSCustomObject]@{
						VMName      = $vmName
						biosUuid    = $biosUuid
						device_name = $deviceName
						mac_address = $macAddress
						SegmentPort = $sp.display_name
						Tags        = $spTags
					}
				}
			}
		}
	}
	
	if ($segmentPortReport.Count -gt 0) {
		$segmentPortReport | Export-Csv "$ReportFolder\SegmentPort-Tags_$date.csv" -NoTypeInformation
		Write-Host "Segment Port Tag Report Exported to $ReportFolder\SegmentPort-Tags_$date.csv" -Foregroundcolor Green
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] Exported Segment Port Tag Report to $ReportFolder\SegmentPort-Tags_$date.csv")
	}
}

# ============================================================
# Effective IP workflow functions (menu options 4 / 5 / 15)
# ============================================================

# 17 – Export each group's effective IPs that are not covered by existing static members.
#      Writes Domain, GroupName, GroupId, EffectiveIP to $EffectiveIpOutput (overwrites on each run).
Function Invoke-ExportEffectiveIPs {
	$msg = "Exporting Effective IPs..."
	Write-Host $msg -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)

	$allRows = @()

	# A Global Manager requires an enforcement_point_path on the members/ip-addresses call
	# (otherwise: error 500027 "Null or empty enforcement point provided"). Discover them once.
	$epPaths = @()
	if ($SourceGlobal) {
		$sites = Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword `
			-Uri "/$srcapipath/api/v1/$srcinfrapath/sites"
		foreach ($site in @($sites)) {
			$eps = Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword `
				-Uri "/$srcapipath/api/v1/$srcinfrapath/sites/$($site.id)/enforcement-points"
			foreach ($ep in @($eps)) {
				if ($ep.path) { $epPaths += $ep.path }
			}
		}
		if ($epPaths.Count -eq 0) {
			Write-Host "No enforcement points found on the Global Manager; cannot query effective IPs." -ForegroundColor Yellow
			return
		}
		Write-Host "Discovered $($epPaths.Count) enforcement point(s)." -ForegroundColor Cyan
	}

	foreach ($Domain in $DomainMap) {
		$SourceGroups = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword `
				-Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$($Domain.SourceDomainID)/groups") |
		Where-Object { $_._system_owned -match 'False' -and $_._create_user -notmatch "system" }

		foreach ($group in $SourceGroups) {
			Write-Host "Processing $($group.display_name)" -ForegroundColor Cyan

			$ipUri = "/$srcapipath/api/v1/$srcinfrapath/domains/$($Domain.SourceDomainID)/groups/$($group.id)/members/ip-addresses"
			if ($SourceGlobal) {
				# Query each enforcement point and union (deduplicated) the results.
				$effectiveIps = @()
				foreach ($ep in $epPaths) {
					$r = Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword `
						-Uri ($ipUri + "?enforcement_point_path=" + [uri]::EscapeDataString($ep))
					if ($r) { $effectiveIps += $r }
				}
				$effectiveIps = @($effectiveIps | Select-Object -Unique)
			}
			else {
				$effectiveIps = Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword `
					-Uri $ipUri
			}

			if (-not $effectiveIps -or $effectiveIps.Count -eq 0) {
				Write-Host "  No effective IPs." -ForegroundColor DarkGray
				continue
			}

			# Static IPs already pinned on this group (no extra API call needed)
			$staticIps = @($group.expression |
				Where-Object { $_.resource_type -eq "IPAddressExpression" } |
				Select-Object -ExpandProperty ip_addresses)

			# Keep only effective IPs not already covered by a static member
			$netNewIps = @()
			foreach ($ip in $effectiveIps) {
				if (-not (Test-IpWithinStaticMember -EffectiveIP $ip -StaticIpList $staticIps)) {
					$netNewIps += $ip
				}
			}

			$msg = "  Effective: $($effectiveIps.Count) | Static: $($staticIps.Count) | To pin: $($netNewIps.Count)"
			Write-Host $msg -ForegroundColor Yellow
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] $($group.display_name): $msg")

			foreach ($ip in $netNewIps) {
				$allRows += [PSCustomObject]@{
					Domain      = $Domain.SourceDomainID
					GroupName   = $group.display_name
					GroupId     = $group.id
					EffectiveIP = $ip
				}
			}
		}
	}

	if ($allRows.Count -gt 0) {
		$existingKeys = [System.Collections.Generic.HashSet[string]]::new()
		$fileExists = Test-Path $EffectiveIpOutput
		if ($fileExists) {
			try {
				$existingRows = Import-Csv -Path $EffectiveIpOutput -ErrorAction Stop
				foreach ($row in $existingRows) {
					$key = "$($row.Domain)|$($row.GroupId)|$($row.EffectiveIP)"
					[void]$existingKeys.Add($key)
				}
			}
			catch {
				Write-Host "Warning: Could not read existing $EffectiveIpOutput. Proceeding without deduplication against existing file." -ForegroundColor Yellow
			}
		}

		$newRowsToExport = @()
		foreach ($row in $allRows) {
			$key = "$($row.Domain)|$($row.GroupId)|$($row.EffectiveIP)"
			if (-not $existingKeys.Contains($key)) {
				$newRowsToExport += $row
				[void]$existingKeys.Add($key)
			}
		}

		if ($newRowsToExport.Count -gt 0) {
			$exportSuccess = $false
			Do {
				Try {
					if ($fileExists) {
						$newRowsToExport | Export-Csv -Path $EffectiveIpOutput -NoTypeInformation -Append
					}
					else {
						$newRowsToExport | Export-Csv -Path $EffectiveIpOutput -NoTypeInformation
					}
					$exportSuccess = $true
				}
				Catch [System.IO.IOException] {
					Write-Host "Error! The $EffectiveIpOutput file is open. Please close it and press Enter to retry." -ForegroundColor Yellow
					Read-Host
				}
				Catch {
					Write-Host "An error occurred writing to $EffectiveIpOutput. Resolve this before continuing." -ForegroundColor Red
					Read-Host
				}
			} Until ($exportSuccess)
			$msg = "Exported $($newRowsToExport.Count) new effective IP entries to $EffectiveIpOutput."
		}
		else {
			$msg = "No net-new effective IPs found that aren't already in $EffectiveIpOutput. Nothing written."
		}
	}
	else {
		$msg = "No net-new effective IPs found. Nothing written to $EffectiveIpOutput."
	}
	Write-Host $msg -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
}

# 18 – Add manifest effective IPs to source and destination groups as static IPAddressExpression members.
#      Merges into an existing IPAddressExpression when present; otherwise creates one
#      (with a ConjunctionOperator OR before it if other expressions already exist).
Function Invoke-AddEffectiveIPs {
	$msg = "Adding Effective IPs to source and destination groups..."
	Write-Host $msg -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)

	$targetChoice = Read-Host "Add Effective IPs to (S)ource, (D)estination, or (B)oth? [S/D/B]"
	while ($targetChoice -notmatch '^[sSdBb]$') {
		$targetChoice = Read-Host "Invalid input. Add Effective IPs to (S)ource, (D)estination, or (B)oth? [S/D/B]"
	}

	$updateSource = ($targetChoice -match '^[sSbB]$')
	$updateDest = ($targetChoice -match '^[dDbB]$')

	try {
		$manifest = Import-Csv -Path $EffectiveIpOutput -ErrorAction Stop
	}
	catch {
		$msg = "Error: Could not import $EffectiveIpOutput. Run option 4 (Export Effective IPs) first."
		Write-Host $msg -ForegroundColor Red
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		return
	}

	if (-not $manifest -or @($manifest).Count -eq 0) {
		Write-Host "No entries found in $EffectiveIpOutput." -ForegroundColor Yellow
		return
	}

	foreach ($Domain in $DomainMap) {
		$domainRows = @($manifest | Where-Object { $_.Domain -eq $Domain.SourceDomainID })
		if ($domainRows.Count -eq 0) { continue }

		$SourceGroups = Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword `
			-Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$($Domain.SourceDomainID)/groups"
		$DestGroups = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword `
			-Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $Domain.DestinationDomainID)/groups"

		$uniqueGroupIds = $domainRows | Select-Object -ExpandProperty GroupId -Unique

		foreach ($groupId in $uniqueGroupIds) {
			$manifestIps = @($domainRows | Where-Object { $_.GroupId -eq $groupId } | Select-Object -ExpandProperty EffectiveIP)
			$invalidIps = @($manifestIps | Where-Object { $_ -notmatch '^[\d\.:a-fA-F/\-]+$' })
			if ($invalidIps.Count -gt 0) {
				$msg = "Group '$groupId': skipping $($invalidIps.Count) invalid IP value(s) in manifest. Re-run Option 4 to regenerate a clean CSV."
				Write-Host $msg -ForegroundColor Yellow
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
				$manifestIps = @($manifestIps | Where-Object { $_ -match '^[\d\.:a-fA-F/\-]+$' })
				if ($manifestIps.Count -eq 0) { continue }
			}

			# Source group
			if ($updateSource) {
				$srcGroup = $SourceGroups | Where-Object { $_.id -eq $groupId } | Select-Object -First 1
				if ($srcGroup) {
					$srcIpExpr = @($srcGroup.expression) | Where-Object { $_.resource_type -eq "IPAddressExpression" } | Select-Object -First 1
					if ($srcIpExpr) {
						$existingIps = @($srcIpExpr.ip_addresses)
						$addIps = @($manifestIps | Where-Object { $existingIps -notcontains $_ })
						if ($addIps.Count -gt 0) {
							$mergedIps = $existingIps + $addIps
							$expressionId = if ($srcIpExpr.id) { $srcIpExpr.id } else { "IPAddressExpression-1" }
							$msg = "$($srcGroup.display_name) [SOURCE]: merging $($addIps.Count) new IP(s) into existing IPAddressExpression '$expressionId' (retaining $($existingIps.Count) existing)."
							Write-Host $msg -ForegroundColor Cyan
							Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
							
							$exprBody = [PSCustomObject]@{ ip_addresses = $mergedIps; resource_type = "IPAddressExpression" } | ConvertTo-Json -Depth 3
							Invoke-NSXRequest -Method 'PATCH' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword `
								-Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$($Domain.SourceDomainID)/groups/$($srcGroup.id)/ip-address-expressions/$expressionId" `
								-Body $exprBody
						}
						else {
							$msg = "$($srcGroup.display_name) [SOURCE]: all manifest IPs already present. No PATCH needed."
							Write-Host $msg -ForegroundColor DarkGray
							Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
						}
					}
					else {
						$mergedIps = $manifestIps
						$expressionId = "IPAddressExpression-1"
						$msg = "$($srcGroup.display_name) [SOURCE]: creating new IPAddressExpression '$expressionId' with $($manifestIps.Count) IP(s)."
						Write-Host $msg -ForegroundColor Cyan
						Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
						
						$exprBody = [PSCustomObject]@{ ip_addresses = $mergedIps; resource_type = "IPAddressExpression" } | ConvertTo-Json -Depth 3
						Invoke-NSXRequest -Method 'PATCH' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword `
							-Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$($Domain.SourceDomainID)/groups/$($srcGroup.id)/ip-address-expressions/$expressionId" `
							-Body $exprBody
					}
				}
				else {
					$msg = "Warning: Source group '$groupId' not found in domain '$($Domain.SourceDomainID)'. Skipping source update."
					Write-Host $msg -ForegroundColor Yellow
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
				}
			}

			# Destination group (prefix + groupId)
			if ($updateDest) {
				$dstGroupId = $prefix + $groupId
				$dstGroup = $DestGroups | Where-Object { $_.id -eq $dstGroupId } | Select-Object -First 1
				if ($dstGroup) {
					$dstIpExpr = @($dstGroup.expression) | Where-Object { $_.resource_type -eq "IPAddressExpression" } | Select-Object -First 1
					if ($dstIpExpr) {
						$existingIps = @($dstIpExpr.ip_addresses)
						$addIps = @($manifestIps | Where-Object { $existingIps -notcontains $_ })
						if ($addIps.Count -gt 0) {
							$mergedIps = $existingIps + $addIps
							$expressionId = if ($dstIpExpr.id) { $dstIpExpr.id } else { "IPAddressExpression-1" }
							$msg = "$($dstGroup.display_name) [DESTINATION]: merging $($addIps.Count) new IP(s) into existing IPAddressExpression '$expressionId' (retaining $($existingIps.Count) existing)."
							Write-Host $msg -ForegroundColor Cyan
							Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
							
							$exprBody = [PSCustomObject]@{ ip_addresses = $mergedIps; resource_type = "IPAddressExpression" } | ConvertTo-Json -Depth 3
							Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword `
								-Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $Domain.DestinationDomainID)/groups/$($dstGroup.id)/ip-address-expressions/$expressionId" `
								-Body $exprBody
						}
						else {
							$msg = "$($dstGroup.display_name) [DESTINATION]: all manifest IPs already present. No PATCH needed."
							Write-Host $msg -ForegroundColor DarkGray
							Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
						}
					}
					else {
						$mergedIps = $manifestIps
						$expressionId = "IPAddressExpression-1"
						$msg = "$($dstGroup.display_name) [DESTINATION]: creating new IPAddressExpression '$expressionId' with $($manifestIps.Count) IP(s)."
						Write-Host $msg -ForegroundColor Cyan
						Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
						
						$exprBody = [PSCustomObject]@{ ip_addresses = $mergedIps; resource_type = "IPAddressExpression" } | ConvertTo-Json -Depth 3
						Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword `
							-Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $Domain.DestinationDomainID)/groups/$($dstGroup.id)/ip-address-expressions/$expressionId" `
							-Body $exprBody
					}
				}
				else {
					$msg = "Warning: Destination group '$dstGroupId' not found in domain '$($Domain.DestinationDomainID)'. Skipping destination update."
					Write-Host $msg -ForegroundColor Yellow
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
				}
			}
		}
	}

	$msg = "Adding Effective IPs Completed."
	Write-Host $msg -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
}

# 19 – Remove manifest effective IPs from source groups and destination groups.
#      Only removes the exact IPs listed in the manifest; pre-existing static members are never touched.
#      Drops an IPAddressExpression (and its adjacent ConjunctionOperator) when it becomes empty.
Function Invoke-RemoveEffectiveIPs {
	$msg = "Removing Effective IPs from source and destination groups..."
	Write-Host $msg -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)

	$targetChoice = Read-Host "Remove Effective IPs from (S)ource, (D)estination, or (B)oth? [S/D/B]"
	while ($targetChoice -notmatch '^[sSdBb]$') {
		$targetChoice = Read-Host "Invalid input. Remove Effective IPs from (S)ource, (D)estination, or (B)oth? [S/D/B]"
	}

	$updateSource = ($targetChoice -match '^[sSbB]$')
	$updateDest = ($targetChoice -match '^[dDbB]$')

	try {
		$manifest = Import-Csv -Path $EffectiveIpOutput -ErrorAction Stop
	}
	catch {
		$msg = "Error: Could not import $EffectiveIpOutput. Run option 4 (Export Effective IPs) first."
		Write-Host $msg -ForegroundColor Red
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		return
	}

	if (-not $manifest -or @($manifest).Count -eq 0) {
		Write-Host "No entries found in $EffectiveIpOutput." -ForegroundColor Yellow
		return
	}

	foreach ($Domain in $DomainMap) {
		$domainRows = @($manifest | Where-Object { $_.Domain -eq $Domain.SourceDomainID })
		if ($domainRows.Count -eq 0) { continue }

		$SourceGroups = Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword `
			-Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$($Domain.SourceDomainID)/groups"
		$DestGroups = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword `
			-Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $Domain.DestinationDomainID)/groups"

		$uniqueGroupIds = $domainRows | Select-Object -ExpandProperty GroupId -Unique

		foreach ($groupId in $uniqueGroupIds) {
			$manifestIps = @($domainRows | Where-Object { $_.GroupId -eq $groupId } | Select-Object -ExpandProperty EffectiveIP)

			# Source group
			if ($updateSource) {
				$srcGroup = $SourceGroups | Where-Object { $_.id -eq $groupId } | Select-Object -First 1
				if ($srcGroup) {
					$srcIpExpr = @($srcGroup.expression) | Where-Object { $_.resource_type -eq "IPAddressExpression" } | Select-Object -First 1
					if ($srcIpExpr) {
						$srcExistingIps = @($srcIpExpr.ip_addresses)
						$srcRemainingIps = @($srcExistingIps | Where-Object { $manifestIps -notcontains $_ })
						$srcRemovedCount = $srcExistingIps.Count - $srcRemainingIps.Count
						if ($srcRemovedCount -gt 0) {
							$srcExprId = if ($srcIpExpr.id) { $srcIpExpr.id } else { "IPAddressExpression-1" }
							if ($srcRemainingIps.Count -gt 0) {
								# Some IPs remain — PATCH with the reduced list
								$exprBody = [PSCustomObject]@{ ip_addresses = $srcRemainingIps; resource_type = "IPAddressExpression" } | ConvertTo-Json -Depth 3
								Invoke-NSXRequest -Method 'PATCH' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword `
									-Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$($Domain.SourceDomainID)/groups/$($srcGroup.id)/ip-address-expressions/$srcExprId" `
									-Body $exprBody
							}
							else {
								# All IPs removed — DELETE the expression sub-resource
								Invoke-NSXRequest -Method 'DELETE' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword `
									-Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$($Domain.SourceDomainID)/groups/$($srcGroup.id)/ip-address-expressions/$srcExprId"
							}
							$msg = "$($srcGroup.display_name) [SOURCE]: removed $srcRemovedCount effective IP(s)."
							Write-Host $msg -ForegroundColor Cyan
							Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
						}
						else {
							$msg = "$($srcGroup.display_name) [SOURCE]: manifest IPs not found in IPAddressExpression. No change."
							Write-Host $msg -ForegroundColor DarkGray
							Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
						}
					}
					else {
						$msg = "$($srcGroup.display_name) [SOURCE]: no IPAddressExpression found. No change."
						Write-Host $msg -ForegroundColor DarkGray
						Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
					}
				}
				else {
					$msg = "Warning: Source group '$groupId' not found. Skipping source cleanup."
					Write-Host $msg -ForegroundColor Yellow
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
				}
			}

			# Destination group (prefix + groupId)
			if ($updateDest) {
				$dstGroupId = $prefix + $groupId
				$dstGroup = $DestGroups | Where-Object { $_.id -eq $dstGroupId } | Select-Object -First 1
				if ($dstGroup) {
					$dstIpExpr = @($dstGroup.expression) | Where-Object { $_.resource_type -eq "IPAddressExpression" } | Select-Object -First 1
					if ($dstIpExpr) {
						$dstExistingIps = @($dstIpExpr.ip_addresses)
						$dstRemainingIps = @($dstExistingIps | Where-Object { $manifestIps -notcontains $_ })
						$dstRemovedCount = $dstExistingIps.Count - $dstRemainingIps.Count
						if ($dstRemovedCount -gt 0) {
							$dstExprId = if ($dstIpExpr.id) { $dstIpExpr.id } else { "IPAddressExpression-1" }
							if ($dstRemainingIps.Count -gt 0) {
								$exprBody = [PSCustomObject]@{ ip_addresses = $dstRemainingIps; resource_type = "IPAddressExpression" } | ConvertTo-Json -Depth 3
								Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword `
									-Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $Domain.DestinationDomainID)/groups/$($dstGroup.id)/ip-address-expressions/$dstExprId" `
									-Body $exprBody
							}
							else {
								Invoke-NSXRequest -Method 'DELETE' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword `
									-Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $Domain.DestinationDomainID)/groups/$($dstGroup.id)/ip-address-expressions/$dstExprId"
							}
							$msg = "$($dstGroup.display_name) [DESTINATION]: removed $dstRemovedCount effective IP(s)."
							Write-Host $msg -ForegroundColor Cyan
							Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
						}
						else {
							$msg = "$($dstGroup.display_name) [DESTINATION]: manifest IPs not found in IPAddressExpression. No change."
							Write-Host $msg -ForegroundColor DarkGray
							Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
						}
					}
					else {
						$msg = "$($dstGroup.display_name) [DESTINATION]: no IPAddressExpression found. No change."
						Write-Host $msg -ForegroundColor DarkGray
						Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
					}
				}
				else {
					$msg = "Info: Destination group '$dstGroupId' not found in domain '$($Domain.DestinationDomainID)'. Skipping destination cleanup."
					Write-Host $msg -ForegroundColor DarkGray
					Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
				}
			}
		}
	}

	$msg = "Removing Effective IPs Completed."
	Write-Host $msg -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
}

# Create Groups worksheet

Function Invoke-GroupsWorksheet {
	param (
		$groups
	)

	$GroupArray = @()

	$groups | Foreach { 
		$groupLine = New-Object -TypeName PSObject
		Add-Member -InputObject $groupLine -MemberType 'NoteProperty' -Name 'Duplicate' -Value $_.Name
		Add-Member -InputObject $groupLine -MemberType 'NoteProperty' -Name 'Duplicate Type' -Value $_.Type
		Add-Member -InputObject $groupLine -MemberType 'NoteProperty' -Name 'NSX Instance' -Value ""
		Add-Member -InputObject $groupLine -MemberType 'NoteProperty' -Name 'Display Name' -Value ""
		Add-Member -InputObject $groupLine -MemberType 'NoteProperty' -Name 'ID' -Value ""
		Add-Member -InputObject $groupLine -MemberType 'NoteProperty' -Name 'Created By' -Value ""
		Add-Member -InputObject $groupLine -MemberType 'NoteProperty' -Name 'Modified By' -Value ""
		Add-Member -InputObject $groupLine -MemberType 'NoteProperty' -Name 'Expression' -Value ""
		Add-Member -InputObject $groupLine -MemberType 'NoteProperty' -Name 'Extended Expression' -Value ""
		$GroupArray += $groupLine

		$_.Group | Foreach {
			$groupObjLine = New-Object -TypeName PSObject
			Add-Member -InputObject $groupObjLine -MemberType 'NoteProperty' -Name 'Duplicate' -Value ""
			Add-Member -InputObject $groupObjLine -MemberType 'NoteProperty' -Name 'Duplicate Type' -Value ""
			Add-Member -InputObject $groupObjLine -MemberType 'NoteProperty' -Name 'NSX Instance' -Value $_.Instance
			Add-Member -InputObject $groupObjLine -MemberType 'NoteProperty' -Name 'Display Name' -Value $_.display_name
			Add-Member -InputObject $groupObjLine -MemberType 'NoteProperty' -Name 'ID' -Value $_.id
			Add-Member -InputObject $groupObjLine -MemberType 'NoteProperty' -Name 'Created By' -Value $_._create_user
			Add-Member -InputObject $groupObjLine -MemberType 'NoteProperty' -Name 'Modified By' -Value $_._last_modified_user
			Add-Member -InputObject $groupObjLine -MemberType 'NoteProperty' -Name 'Expression' -Value ($_.expression | Select-Object -ExcludeProperty id, path, relative_path, parent_path, marked_for_delete, overridden, _protection | ConvertTo-Json -depth 10)
			Add-Member -InputObject $groupObjLine -MemberType 'NoteProperty' -Name 'Extended Expression' -Value ($_.extended_expression | Select-Object -ExcludeProperty id, path, relative_path, parent_path, marked_for_delete, overridden, _protection | ConvertTo-Json -depth 10)
			$GroupArray += $groupObjLine

		}
	}

	Return $GroupArray

}

# Create Services worksheet

Function Invoke-ServicesWorksheet {
	param (
		$services
	)

	$ServiceArray = @()

	$services | Foreach { 
		$serviceLine = New-Object -TypeName PSObject
		Add-Member -InputObject $serviceLine -MemberType 'NoteProperty' -Name 'Duplicate' -Value $_.Name
		Add-Member -InputObject $serviceLine -MemberType 'NoteProperty' -Name 'Duplicate Type' -Value $_.Type
		Add-Member -InputObject $serviceLine -MemberType 'NoteProperty' -Name 'NSX Instance' -Value ""
		Add-Member -InputObject $serviceLine -MemberType 'NoteProperty' -Name 'Display Name' -Value ""
		Add-Member -InputObject $serviceLine -MemberType 'NoteProperty' -Name 'ID' -Value ""
		Add-Member -InputObject $serviceLine -MemberType 'NoteProperty' -Name 'Created By' -Value ""
		Add-Member -InputObject $serviceLine -MemberType 'NoteProperty' -Name 'Modified By' -Value ""
		Add-Member -InputObject $serviceLine -MemberType 'NoteProperty' -Name 'Service Type' -Value ""
		Add-Member -InputObject $serviceLine -MemberType 'NoteProperty' -Name 'Service Entries' -Value ""
		$ServiceArray += $ServiceLine

		$_.Group | Foreach {
			$serviceObjLine = New-Object -TypeName PSObject
			Add-Member -InputObject $serviceObjLine -MemberType 'NoteProperty' -Name 'Duplicate' -Value ""
			Add-Member -InputObject $serviceObjLine -MemberType 'NoteProperty' -Name 'Duplicate Type' -Value ""
			Add-Member -InputObject $serviceObjLine -MemberType 'NoteProperty' -Name 'NSX Instance' -Value $_.Instance
			Add-Member -InputObject $serviceObjLine -MemberType 'NoteProperty' -Name 'Display Name' -Value $_.display_name
			Add-Member -InputObject $serviceObjLine -MemberType 'NoteProperty' -Name 'ID' -Value $_.id
			Add-Member -InputObject $serviceObjLine -MemberType 'NoteProperty' -Name 'Created By' -Value $_._create_user
			Add-Member -InputObject $serviceObjLine -MemberType 'NoteProperty' -Name 'Modified By' -Value $_._last_modified_user
			Add-Member -InputObject $serviceObjLine -MemberType 'NoteProperty' -Name 'Service Type' -Value $_.service_type
			Add-Member -InputObject $serviceObjLine -MemberType 'NoteProperty' -Name 'Service Entries' -Value ($_.service_entries | Select-Object -ExcludeProperty id, path, relative_path, parent_path, marked_for_delete, overridden, _protection, unique_id, realization_id, owner_id, _system_owned, _create_time, _create_user, _last_modified_time, _last_modified_user, _revision | ConvertTo-Json -depth 10)
			$ServiceArray += $ServiceObjLine

		}
	}

	Return $ServiceArray

}

# Create Profiles worksheet

Function Invoke-ProfilesWorksheet {
	param (
		$profiles
	)

	$ProfileArray = @()

	$profiles | Foreach { 
		$profileLine = New-Object -TypeName PSObject
		Add-Member -InputObject $profileLine -MemberType 'NoteProperty' -Name 'Duplicate' -Value $_.Name
		Add-Member -InputObject $profileLine -MemberType 'NoteProperty' -Name 'Duplicate Type' -Value $_.Type
		Add-Member -InputObject $profileLine -MemberType 'NoteProperty' -Name 'NSX Instance' -Value ""
		Add-Member -InputObject $profileLine -MemberType 'NoteProperty' -Name 'Display Name' -Value ""
		Add-Member -InputObject $profileLine -MemberType 'NoteProperty' -Name 'ID' -Value ""
		Add-Member -InputObject $profileLine -MemberType 'NoteProperty' -Name 'Created By' -Value ""
		Add-Member -InputObject $profileLine -MemberType 'NoteProperty' -Name 'Modified By' -Value ""
		Add-Member -InputObject $profileLine -MemberType 'NoteProperty' -Name 'Attributes' -Value ""
		$profileArray += $profileLine

		$_.Group | Foreach {
			$profileObjLine = New-Object -TypeName PSObject
			Add-Member -InputObject $ProfileObjLine -MemberType 'NoteProperty' -Name 'Duplicate' -Value ""
			Add-Member -InputObject $ProfileObjLine -MemberType 'NoteProperty' -Name 'Duplicate Type' -Value ""
			Add-Member -InputObject $ProfileObjLine -MemberType 'NoteProperty' -Name 'NSX Instance' -Value $_.Instance
			Add-Member -InputObject $ProfileObjLine -MemberType 'NoteProperty' -Name 'Display Name' -Value $_.display_name
			Add-Member -InputObject $ProfileObjLine -MemberType 'NoteProperty' -Name 'ID' -Value $_.id
			Add-Member -InputObject $ProfileObjLine -MemberType 'NoteProperty' -Name 'Created By' -Value $_._create_user
			Add-Member -InputObject $ProfileObjLine -MemberType 'NoteProperty' -Name 'Modified By' -Value $_._last_modified_user
			Add-Member -InputObject $ProfileObjLine -MemberType 'NoteProperty' -Name 'Attributes' -Value ($_.attributes | Select-Object -ExcludeProperty id, path, relative_path, parent_path, marked_for_delete, overridden, _protection, unique_id, realization_id, owner_id, _system_owned, _create_time, _create_user, _last_modified_time, _last_modified_user, _revision | ConvertTo-Json -Depth 10)
			$ProfileArray += $ProfileObjLine

		}
	}

	Return $ProfileArray

}

# Create Profiles worksheet

Function Invoke-PolicyWorksheet {
	param (
		$policies
	)

	$PolicyArray = @()

	$policies | Foreach { 
		$policyLine = New-Object -TypeName PSObject
		Add-Member -InputObject $policyLine -MemberType 'NoteProperty' -Name 'Duplicate' -Value $_.Name
		Add-Member -InputObject $policyLine -MemberType 'NoteProperty' -Name 'Duplicate Type' -Value $_.Type
		Add-Member -InputObject $policyLine -MemberType 'NoteProperty' -Name 'NSX Instance' -Value ""
		Add-Member -InputObject $policyLine -MemberType 'NoteProperty' -Name 'Display Name' -Value ""
		Add-Member -InputObject $policyLine -MemberType 'NoteProperty' -Name 'ID' -Value ""
		Add-Member -InputObject $policyLine -MemberType 'NoteProperty' -Name 'Created By' -Value ""
		Add-Member -InputObject $policyLine -MemberType 'NoteProperty' -Name 'Modified By' -Value ""
		Add-Member -InputObject $policyLine -MemberType 'NoteProperty' -Name 'Description' -Value ""
		Add-Member -InputObject $policyLine -MemberType 'NoteProperty' -Name 'Sequence Number' -Value ""
		Add-Member -InputObject $policyLine -MemberType 'NoteProperty' -Name 'Category' -Value ""
		Add-Member -InputObject $policyLine -MemberType 'NoteProperty' -Name 'Scope' -Value ""
		$policyArray += $policyLine

		$_.Group | Foreach {
			$policyObjLine = New-Object -TypeName PSObject
			Add-Member -InputObject $policyObjLine -MemberType 'NoteProperty' -Name 'Duplicate' -Value ""
			Add-Member -InputObject $policyObjLine -MemberType 'NoteProperty' -Name 'Duplicate Type' -Value ""
			Add-Member -InputObject $policyObjLine -MemberType 'NoteProperty' -Name 'NSX Instance' -Value $_.Instance
			Add-Member -InputObject $policyObjLine -MemberType 'NoteProperty' -Name 'Display Name' -Value $_.display_name
			Add-Member -InputObject $policyObjLine -MemberType 'NoteProperty' -Name 'ID' -Value $_.id
			Add-Member -InputObject $policyObjLine -MemberType 'NoteProperty' -Name 'Created By' -Value $_._create_user
			Add-Member -InputObject $policyObjLine -MemberType 'NoteProperty' -Name 'Modified By' -Value $_._last_modified_user
			Add-Member -InputObject $policyObjLine -MemberType 'NoteProperty' -Name 'Description' -Value $_.description
			Add-Member -InputObject $policyObjLine -MemberType 'NoteProperty' -Name 'Sequence Number' -Value $_.sequence_number
			Add-Member -InputObject $policyObjLine -MemberType 'NoteProperty' -Name 'Category' -Value $_.Category
			Add-Member -InputObject $policyObjLine -MemberType 'NoteProperty' -Name 'Scope' -Value ($_.scope | ConvertTo-Json)
			$PolicyArray += $policyObjLine

		}
	}

	Return $PolicyArray

}

# Duplicates Report function

Function Invoke-DuplicateReport {

	$date = Get-Date -format "yyyyMMdd_HHmmss"
	$ReportFolder = "Reports"
	if (!(Test-Path -PathType Container $ReportFolder)) {
		New-Item -ItemType Directory -Path $ReportFolder | Out-Null
	}
	$response = "$ReportFolder\DuplicatesReport_$date.xlsx"

	$GroupArray = @()
	$ServicesArray = @()
	$ProfilesArray = @()
	$PoliciesArray = @()

	$SourceGroups = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$SourceDomain/groups") | Where-Object { $_._system_owned -match 'False' -and $_._create_user -notmatch "system" } | Sort-Object { $_.expression.resource_type } | Select-Object -ExcludeProperty path, reference, _create_time, _last_modified_time, _revision, _protection, _system_owned, overridden, marked_for_delete, owner_id, realization_id, unique_id, parent_path, relative_path 
	$SourceGroups | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Instance" -Value $SourceNsxManager }
	$SourceServices = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/services?default_service=false") | Select-Object -ExcludeProperty path, is_default, _create_time, _last_modified_time, _revision, _protection, _system_owned, overridden, marked_for_delete, owner_id, realization_id, unique_id, parent_path, relative_path 
	$SourceServices | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Instance" -Value $SourceNsxManager }
	$SourceProfiles = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/context-profiles/") | Where-Object { $_._system_owned -match "False" } | Select-Object -ExcludeProperty path, _create_time, _last_modified_time, _revision, _protection, _system_owned, overridden, marked_for_delete, owner_id, realization_id, unique_id, parent_path, relative_path 
	$SourceProfiles | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Instance" -Value $SourceNsxManager }
	$SourcePolicies = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$SourceDomain/security-policies") | Where-Object { $_.is_default -match "False" -and $_._system_owned -match "False" } | Select-Object -ExcludeProperty path, _create_time, _last_modified_time, _revision, _protection, _system_owned, overridden, marked_for_delete, owner_id, realization_id, unique_id, parent_path, relative_path, remote_path, connectivity_strategy, default_rule_id, internal_sequence_number, is_default, lock_modified_by, lock_modified_time, origin_site_id, target_type, resource_type 
	$SourcePolicies | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Instance" -Value $SourceNsxManager }

	$DestinationGroups = ((Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $DestinationDomain)/groups") | Where-Object { $_._system_owned -match 'False' }) | Select-Object -ExcludeProperty path, reference, _create_time, _last_modified_time, _revision, _protection, _system_owned, overridden, marked_for_delete, owner_id, realization_id, unique_id, parent_path, relative_path 
	$DestinationGroups | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Instance" -Value $DestinationNsxManager }
	$DestinationServices = (Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/services?default_service=false") | Select-Object -ExcludeProperty path, is_default, _create_time, _last_modified_time, _revision, _protection, _system_owned, overridden, marked_for_delete, owner_id, realization_id, unique_id, parent_path, relative_path 
	$DestinationServices | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Instance" -Value $DestinationNsxManager }
	$DestinationProfiles = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/context-profiles/" | Where-Object { $_._system_owned -match "False" } | Select-Object -ExcludeProperty path, _create_time, _last_modified_time, _revision, _protection, _system_owned, overridden, marked_for_delete, owner_id, realization_id, unique_id, parent_path, relative_path 
	$DestinationProfiles | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Instance" -Value $DestinationNsxManager }
	$DestinationPolicies = (Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $DestinationDomain)/security-policies") | Where-Object { $_.is_default -match "False" -and $_._system_owned -match "False" } | Select-Object -ExcludeProperty path, _create_time, _last_modified_time, _revision, _protection, _system_owned, overridden, marked_for_delete, owner_id, realization_id, unique_id, parent_path, relative_path, remote_path, connectivity_strategy, default_rule_id, internal_sequence_number, is_default, lock_modified_by, lock_modified_time, origin_site_id, target_type, resource_type 
	$DestinationPolicies | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Instance" -Value $DestinationNsxManager }

	$DupGroups = $SourceGroups + $DestinationGroups | Group-Object -Property display_name, id | Where-Object { $_.Count -gt 1 }
	$DupGroups | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Type" -Value "Full" }
	$DupServices = $SourceServices + $DestinationServices | Group-Object -Property display_name, id | Where-Object { $_.Count -gt 1 }
	$DupServices | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Type" -Value "Full" }
	$DupProfiles = $SourceProfiles + $DestinationProfiles | Group-Object -Property display_name, id | Where-Object { $_.Count -gt 1 }
	$DupProfiles | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Type" -Value "Full" }
	$DupPolicies = $SourcePolicies + $DestinationPolicies | Group-Object -Property display_name, id | Where-Object { $_.Count -gt 1 }
	$DupPolicies | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Type" -Value "Full" }

	$DupGroupsName = $SourceGroups + $DestinationGroups | Group-Object -Property display_name | Where-Object { $DupGroups.group.display_name -notcontains $_.Name } | Where-Object { $_.Count -gt 1 }
	$DupGroupsName | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Type" -Value "Name" }
	$DupServicesName = $SourceServices + $DestinationServices | Group-Object -Property display_name | Where-Object { $DupServices.group.display_name -notcontains $_.Name } | Where-Object { $_.Count -gt 1 }
	$DupServicesName | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Type" -Value "Name" }
	$DupProfilesName = $SourceProfiles + $DestinationProfiles | Group-Object -Property display_name | Where-Object { $DupProfiles.group.display_name -notcontains $_.Name } | Where-Object { $_.Count -gt 1 }
	$DupProfilesName | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Type" -Value "Name" }
	$DupPoliciesName = $SourcePolicies + $DestinationPolicies | Group-Object -Property display_name | Where-Object { $DupPolicies.group.display_name -notcontains $_.Name } | Where-Object { $_.Count -gt 1 }
	$DupPoliciesName | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Type" -Value "Name" }

	$DupGroupsId = $SourceGroups + $DestinationGroups | Group-Object -Property id | Where-Object { $DupGroups.group.id -notcontains $_.Name } | Where-Object { $_.Count -gt 1 }
	$DupGroupsId | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Type" -Value "ID" }
	$DupServicesId = $SourceServices + $DestinationServices | Group-Object -Property id | Where-Object { $DupServices.group.id -notcontains $_.Name } | Where-Object { $_.Count -gt 1 }
	$DupServicesId | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Type" -Value "ID" }
	$DupProfilesId = $SourceProfiles + $DestinationProfiles | Group-Object -Property id | Where-Object { $DupProfiles.group.id -notcontains $_.Name } | Where-Object { $_.Count -gt 1 }
	$DupProfilesId | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Type" -Value "ID" }
	$DupPoliciesId = $SourcePolicies + $DestinationPolicies | Group-Object -Property id | Where-Object { $DupPolicies.group.id -notcontains $_.Name } | Where-Object { $_.Count -gt 1 }
	$DupPoliciesId | Foreach-Object { $_ | Add-Member -MemberType NoteProperty -Name "Type" -Value "ID" }
    
	if ($DupGroups) { $GroupArray += Invoke-GroupsWorksheet -Groups $DupGroups }
	if ($DupGroupsName) { $GroupArray += Invoke-GroupsWorksheet -Groups $DupGroupsName }
	if ($DupGroupsId) { $GroupArray += Invoke-GroupsWorksheet -Groups $DupGroupsId }
	if ($DupServices) { $ServicesArray += Invoke-ServicesWorksheet -Services $DupServices }
	if ($DupServicesName) { $ServicesArray += Invoke-ServicesWorksheet -Services $DupServicesName }
	if ($DupServicesId) { $ServicesArray += Invoke-ServicesWorksheet -Services $DupServicesId }
	if ($DupProfiles) { $ProfilesArray += Invoke-ProfilesWorksheet -Profiles $DupProfiles }
	if ($DupProfilesName) { $ProfilesArray += Invoke-ProfilesWorksheet -Profiles $DupProfilesName }
	if ($DupProfilesId) { $ProfilesArray += Invoke-ProfilesWorksheet -Profiles $DupProfilesId }
	if ($DupPolicies) { $PoliciesArray += Invoke-PolicyWorksheet -Policies $DupPolicies }
	if ($DupPoliciesName) { $PoliciesArray += Invoke-PolicyWorksheet -Policies $DupPoliciesName }
	if ($DupPoliciesId) { $PoliciesArray += Invoke-PolicyWorksheet -Policies $DupPoliciesId }

	$GroupArray | Export-Excel -Path $response -WorkSheetName "Groups" -ClearSheet -AutoSize -Title "Groups" -TitleBold -TitleSize 20 -AutoFilter
	$ServicesArray | Export-Excel -Path $response -WorkSheetName "Services" -ClearSheet -AutoSize -Title "Services" -TitleBold -TitleSize 20 -AutoFilter
	$ProfilesArray | Export-Excel -Path $response -WorkSheetName "Profiles" -ClearSheet -AutoSize -Title "Profiles" -TitleBold -TitleSize 20 -AutoFilter
	$PoliciesArray | Export-Excel -Path $response -WorkSheetName "Policies" -ClearSheet -AutoSize -Title "Policies" -TitleBold -TitleSize 20 -AutoFilter

}

# Set destination API / infra paths based on Org/Project parameters

Function Set-DestinationPaths {

	if ($DestinationGlobal -and ($DestinationOrg -or $DestinationProject)) {
		Write-Host "ERROR: DestinationGlobal cannot be combined with DestinationOrg or DestinationProject." -ForegroundColor Red
		exit 1
	}

	if ($DestinationGlobal) {
		$script:dstapipath = "global-manager"
		$script:dstinfrapath = "global-infra"
		$script:DestMode = "default"
		$msg = "Destination mode: default (Global Manager)"
		Write-Host $msg -ForegroundColor Cyan
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		return
	}

	$script:dstapipath = "policy"

	if ($DestinationProject) {
		if (-not $DestinationOrg) {
			Write-Host "ERROR: DestinationProject requires DestinationOrg." -ForegroundColor Red
			exit 1
		}
		$script:dstinfrapath = "orgs/$DestinationOrg/projects/$DestinationProject/infra"
		$script:DestMode = "project"

		if ($DestinationVpc) {
			$script:DestMode = 'vpc'
			$script:DestVpcBase = "orgs/$DestinationOrg/projects/$DestinationProject/vpcs/$DestinationVpc"
			$caveatMsg = "VPC destination mode: Groups and Security Policies will be placed in VPC '$DestinationVpc'. Services and Context Profiles remain at Project level and are shared via '$($script:ShareName)'. NOTE: Segment-based group membership is converted to VPC subnets using the same ID; verify the matching subnets exist in the VPC."
			# Displayed by Show-Menu (the screen is cleared before the menu is drawn), so only log it here.
			Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $caveatMsg)
		}
	}
	elseif ($DestinationOrg) {
		Write-Host "ERROR: DestinationOrg alone is not valid. Please also specify DestinationProject." -ForegroundColor Red
		exit 1
	}
	else {
		$script:dstinfrapath = "infra"
		$script:DestMode = "default"
		$script:DestVpcBase = $null
	}

	$msg = "Destination mode: $($script:DestMode) | Infra path: $($script:dstinfrapath)"
	Write-Host $msg -ForegroundColor Cyan
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
}

# Return the scope-base prefix used for destination group and security-policy URIs.
# In VPC mode, security policies and (optionally) groups are placed inside the VPC.

Function Get-DstScopeBase {
	param(
		[string]$DomainId,
		[string]$ObjectType = 'group'
	)
	if ($script:DestMode -eq 'vpc') {
		if ($ObjectType -eq 'securitypolicy') {
			return $script:DestVpcBase
		}
		if ($ObjectType -eq 'group') {
			return $script:DestVpcBase
		}
	}
	return "$dstinfrapath/domains/$DomainId"
}

# Rewrite group-reference paths in the given array for the destination.

Function Update-DstGroupRefs {
	param(
		[string[]]$Refs,
		[string]$SrcDomainId,
		[string]$DstDomainId
	)
	if (-not $Refs) { return $Refs }
	# In VPC mode, rewrite each group ref to the VPC path.
	# Non-path tokens (e.g. "ANY") are passed through unchanged.
	if ($script:DestMode -eq 'vpc') {
		return @($Refs | ForEach-Object {
				if ($_ -match '/groups/') {
					$groupId = ($_ -split '/groups/')[-1]
					"/$script:DestVpcBase/groups/$prefix$groupId"
				}
				else { $_ }
			})
	}
	return @($Refs.replace("/domains/$SrcDomainId/groups/", "/domains/$DstDomainId/groups/$prefix") `
			-replace "/.*infra/", "/$dstinfrapath/")
}

# Interactive Destination Scope selector — lists Orgs / Projects from the destination

Function Invoke-SetDestinationScope {

	Write-Host "Setting Destination Scope..." -ForegroundColor Green
	Write-Host

	$Orgs = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/orgs"
	if (-not $Orgs) {
		Write-Host "No Orgs found on destination. Reverting to default scope." -ForegroundColor Yellow
		$script:DestinationOrg = $null
		$script:DestinationProject = $null
		Set-DestinationPaths
		return
	}

	Write-Host "Available Orgs:" -ForegroundColor Cyan
	Write-Host $($Orgs.id) -Separator "`n" -ForegroundColor DarkYellow
	Write-Host
	$orgResponse = Read-Host "Enter Org ID (leave blank to revert to default destination)"
	Write-Host

	if (-not $orgResponse) {
		$script:DestinationOrg = $null
		$script:DestinationProject = $null
		Set-DestinationPaths
		return
	}

	$Projects = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/orgs/$orgResponse/projects"
	if (-not $Projects) {
		Write-Host "No Projects found for Org '$orgResponse'. Reverting to default scope." -ForegroundColor Yellow
		$script:DestinationOrg = $null
		$script:DestinationProject = $null
		Set-DestinationPaths
		return
	}

	Write-Host "Available Projects in Org '$orgResponse':" -ForegroundColor Cyan
	Write-Host $($Projects.id) -Separator "`n" -ForegroundColor DarkYellow
	Write-Host
	$projectResponse = Read-Host "Enter Project ID (leave blank to revert to default)"
	Write-Host

	if (-not $projectResponse) {
		$script:DestinationOrg = $null
		$script:DestinationProject = $null
		Set-DestinationPaths
		return
	}

	$script:DestinationOrg = $orgResponse
	$script:DestinationProject = $projectResponse

	$Vpcs = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/orgs/$orgResponse/projects/$projectResponse/vpcs"
	if ($Vpcs) {
		Write-Host "Available VPCs in Project '$projectResponse' (leave blank for Project scope):" -ForegroundColor Cyan
		Write-Host $($Vpcs.id) -Separator "`n" -ForegroundColor DarkYellow
		Write-Host
		$vpcResponse = Read-Host "Enter VPC ID (leave blank for Project scope)"
		Write-Host
		$script:DestinationVpc = if ($vpcResponse) { $vpcResponse } else { $null }
	}
	else {
		$script:DestinationVpc = $null
	}

	Set-DestinationPaths
}

# ── Resource Share helpers (VPC mode only) ──────────────────────────────────

# Return the list of VPC path strings for every VPC in the destination project.

Function Get-ProjectVpcPaths {
	$vpcs = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/orgs/$DestinationOrg/projects/$DestinationProject/vpcs"
	if (-not $vpcs) { return @() }
	return @($vpcs | ForEach-Object { "/orgs/$DestinationOrg/projects/$DestinationProject/vpcs/$($_.id)" })
}

# Ensure the vDefend_Migrator_Share Share object exists (create or refresh sharedWith).

Function Confirm-ResourceShare {
	$vpcPaths = Get-ProjectVpcPaths
	$shareBody = [PSCustomObject]@{
		resource_type    = "Share"
		display_name     = $script:ShareName
		id               = $script:ShareName
		sharedWith       = [array]$vpcPaths
		sharing_strategy = "ALL_DESCENDANTS"
	} | ConvertTo-Json -Depth 5
	$msg = "Confirming Resource Share '$($script:ShareName)' in project '$DestinationProject'..."
	Write-Host $msg -ForegroundColor Cyan
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
	Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/shares/$($script:ShareName)" -Body $shareBody
}

# Merge new object paths into the vDefend_Migrator_Share resources child (deduplicated).

Function Add-SharedResources {
	param([string[]]$Paths)
	if (-not $Paths -or $Paths.Count -eq 0) { return }

	Confirm-ResourceShare

	$resourcesUri = "/$dstapipath/api/v1/$dstinfrapath/shares/$($script:ShareName)/resources/$($script:ShareName)"
	$existing = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri $resourcesUri -PassThruError

	$existingObjects = @()
	if ($existing -and -not $existing.IsError -and $existing.resource_objects) {
		$existingObjects = @($existing.resource_objects)
	}

	$existingPaths = @($existingObjects | ForEach-Object { $_.resource_path })

	$newObjects = @($Paths | Where-Object { $existingPaths -notcontains $_ } | ForEach-Object {
			[PSCustomObject]@{
				resource_path    = $_
				include_children = $true
			}
		})

	if ($newObjects.Count -eq 0) {
		Write-Host "  All paths already present in Resource Share; no update needed." -ForegroundColor DarkGray
		return
	}

	$mergedObjects = @($existingObjects) + @($newObjects)

	$body = [PSCustomObject]@{
		resource_type    = "SharedResource"
		id               = $script:ShareName
		resource_objects = $mergedObjects
	} | ConvertTo-Json -Depth 5

	$msg = "  Adding $($newObjects.Count) object path(s) to Resource Share '$($script:ShareName)'..."
	Write-Host $msg -ForegroundColor Cyan
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
	Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri $resourcesUri -Body $body
}

# ── Default-scope system service helpers (Project / VPC mode) ───────────────
# System services live at /infra/services (the "Default" project). They can be shared to a
# Project through a Share created at /infra/shares. Any system service that is not available
# in the default scope has to be created at the Project level instead.

# Return the ids of the system services that exist at the destination's default scope (cached).

Function Get-DefaultScopeSystemServiceIds {
	if ($null -eq $script:DefaultScopeSysSvcIds) {
		$defaultSvcs = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/infra/services"
		$script:DefaultScopeSysSvcIds = @($defaultSvcs | Where-Object { $_.is_default -eq $true -and $_._system_owned -match 'True' } | ForEach-Object { $_.id })
	}
	return , $script:DefaultScopeSysSvcIds
}

# Return the path a rule / nested service must use to reference a system service at the destination.
# Shared system services are referenced via /infra/services/<id>; system services that had to be
# created at the Project level are referenced via the project's infra path.

Function Get-SystemServiceRefPath {
	param([string]$Id)
	if (($script:DestMode -eq 'project' -or $script:DestMode -eq 'vpc') -and (Get-DefaultScopeSystemServiceIds) -cnotcontains $Id) {
		return "/$dstinfrapath/services/$Id"
	}
	return "/infra/services/$Id"
}

# Make sure the given default-scope system services are shared with the destination Project.
# Services that are already shared by any existing Share are left alone; the rest are added to a
# migrator-owned Share created at the default scope (/infra/shares).

Function Confirm-DefaultSystemServiceShare {
	param([string[]]$ServiceIds)
	if (-not $ServiceIds -or $ServiceIds.Count -eq 0) { return }

	$projectPath = "/orgs/$DestinationOrg/projects/$DestinationProject"
	$orgPath = "/orgs/$DestinationOrg"
	$shareName = "$($script:ShareName)_Default_$DestinationProject"

	# Collect the /infra/services paths that are already shared to this Project (or its Org) by any Share.
	$alreadyShared = [System.Collections.Generic.HashSet[string]]::new()
	$defaultShares = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/infra/shares"
	foreach ($share in @($defaultShares)) {
		if ($share.sharedWith -contains $projectPath -or $share.sharedWith -contains $orgPath) {
			$res = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/infra/shares/$($share.id)/resources" -PassThruError
			if ($res -and -not $res.IsError) {
				foreach ($r in @($res)) {
					foreach ($o in @($r.resource_objects)) {
						if ($o.resource_path) { [void]$alreadyShared.Add($o.resource_path) }
					}
				}
			}
		}
	}

	$toShare = @($ServiceIds | Where-Object { -not $alreadyShared.Contains("/infra/services/$_") })
	if ($toShare.Count -eq 0) {
		$msg = "All $($ServiceIds.Count) system service(s) are already shared with project '$DestinationProject'."
		Write-Host $msg -ForegroundColor Cyan
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
		return
	}

	$msg = "Sharing $($toShare.Count) default-scope system service(s) with project '$DestinationProject' via Share '$shareName'..."
	Write-Host $msg -ForegroundColor Cyan
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)

	$shareBody = [PSCustomObject]@{
		resource_type    = "Share"
		display_name     = $shareName
		id               = $shareName
		sharedWith       = [array]@($projectPath)
		sharing_strategy = "NONE_DESCENDANTS"
	} | ConvertTo-Json -Depth 5
	Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/infra/shares/$shareName" -Body $shareBody

	# Merge with anything this share already contains (deduplicated).
	$resourcesUri = "/$dstapipath/api/v1/infra/shares/$shareName/resources/$shareName"
	$existing = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri $resourcesUri -PassThruError
	$existingObjects = @()
	if ($existing -and -not $existing.IsError -and $existing.resource_objects) {
		$existingObjects = @($existing.resource_objects)
	}
	$existingPaths = @($existingObjects | ForEach-Object { $_.resource_path })
	$newObjects = @($toShare | ForEach-Object { "/infra/services/$_" } | Where-Object { $existingPaths -notcontains $_ } | ForEach-Object {
			[PSCustomObject]@{ resource_path = $_; include_children = $true }
		})
	if ($newObjects.Count -eq 0) { return }

	$body = [PSCustomObject]@{
		resource_type    = "SharedResource"
		id               = $shareName
		resource_objects = @($existingObjects) + @($newObjects)
	} | ConvertTo-Json -Depth 5
	Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri $resourcesUri -Body $body
}

# Apply Segment Port Tags

Function Invoke-ApplySegmentPortTags {
	$msg = "Checking all Segment Ports and applying Tags if they are missing..."
	Write-Host $msg -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)

	If (!($SegmentPortTagsFile)) {
		Do {
			Write-Host "SegmentPortTagsFile was not provided or could not be found. This is the Segment Port tags csv report, which must be provided in order to proceed with applying Segment Port tags." -ForegroundColor Yellow
			Write-Host
			$script:SegmentPortTagsFile = Read-Host "Please enter the full file location"
			$SegmentPortTagsFileExists = Test-Path $script:SegmentPortTagsFile 
		} Until ($SegmentPortTagsFileExists)
	}

	Try {
		$csvData = Import-Csv $SegmentPortTagsFile -ErrorAction Stop
	}
	Catch {
		Write-Host "Error while importing the CSV file. Please confirm the file provided is valid." -ForegroundColor Red
		Start-Sleep -Seconds 5
		return 
	}

	Write-Host "Collecting Segment Ports..." -ForegroundColor Green
	$segmentPorts = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/search/query?query=resource_type:SegmentPort"
	
	$vifs = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/search/query?query=resource_type:VirtualNetworkInterface"
	$allVms = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/search/query?query=resource_type:VirtualMachine"

	foreach ($sp in $segmentPorts) {
		# Check if the segment port doesn't have tags
		if (-not $sp.tags -or $sp.tags.Count -eq 0) {
			# Parse VMName from display_name
			if ($sp.display_name -match "^(.*?)\.vmx@") {
				$vmName = $matches[1]
				
				$matchingCsvRows = $csvData | Where-Object { $_.VMName -eq $vmName }
				
				if ($matchingCsvRows) {
					# Verify biosUuid and mac_address
					$attachmentId = $sp.attachment.id
					if ($attachmentId) {
						$matchingVif = $vifs | Where-Object { $_.lport_attachment_id -eq $attachmentId }
						if ($matchingVif) {
							$ownerVmId = $matchingVif.owner_vm_id
							$macAddress = $matchingVif.mac_address
							$matchingVm = $allVms | Where-Object { $_.external_id -eq $ownerVmId }
							
							$biosUuid = ""
							if ($matchingVm -and $matchingVm.compute_ids) {
								$biosUuidEntry = $matchingVm.compute_ids | Where-Object { $_ -match "^biosUuid:" } | Select-Object -First 1
								if ($biosUuidEntry) {
									$biosUuid = $biosUuidEntry -replace "^biosUuid:",""
								}
							}
							
							# Find the specific row for this segment port
							$specificRow = $matchingCsvRows | Where-Object { $_.biosUuid -eq $biosUuid -and $_.mac_address -eq $macAddress }
							
							if ($specificRow) {
								# Match confirmed, apply tags
								$tagsToApply = @()
								if ($specificRow.Tags) {
									$tags = $specificRow.Tags.split(",").trim()
									foreach ($tag in $tags) {
										$tagsToApply += New-Object psobject -Property @{
											scope = $tag.split("|")[0]
											tag = $tag.split("|")[1]
										}
									}
								}
								
								if ($tagsToApply.Count -gt 0) {
									$body = @{
										tags = $tagsToApply
									} | ConvertTo-Json -Depth 10

									# Construct PATCH URI
									$patchUri = "/policy/api/v1$($sp.path)"
									
									$msg = "Applying tags to Segment Port $($sp.display_name) (VM: $vmName, MAC: $macAddress)"
									Write-Host $msg -ForegroundColor Cyan
									Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
									
									Invoke-NSXRequest -Method 'PATCH' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri $patchUri -Body $body
								}
							}
						}
					}
				}
			}
		}
	}
	$msg = "Segment Port Tag Application Complete."
	Write-Host $msg -ForegroundColor Green
	Write-Host
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
}

Function Invoke-RunDiscovery {
	Write-Host "Running Discovery..." -ForegroundColor Green
	
	$date = Get-Date -format "yyyyMMdd_HHmmss"
	$ReportFolder = "Reports"
	if (!(Test-Path -PathType Container $ReportFolder)) {
		New-Item -ItemType Directory -Path $ReportFolder | Out-Null
	}

	# Call Duplicate Report
	Write-Host "Exporting Duplicates Report..." -ForegroundColor Green
	Invoke-DuplicateReport
	
	# Call Effective IPs
	Write-Host "Exporting Effective IPs..." -ForegroundColor Green
	Invoke-ExportEffectiveIPs
	
	# Call Tag Report (Exports VMs and Segment Ports)
	Write-Host "Exporting Tag Report (VMs and Segment Ports)..." -ForegroundColor Green
	Invoke-ExportTagReport
	
	Write-Host "Collecting Groups..." -Foregroundcolor Green
	$FilteredGroups = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$SourceDomain/groups") | Where-Object { $_._system_owned -match 'False' }

	$i = 0
	Foreach ($group in $FilteredGroups) {
		$FilteredGroups[$i].expression = $group.expression.count
		$FilteredGroups[$i].extended_expression = $group.extended_expression.count
		if ($group.group_type) { $FilteredGroups[$i].group_type = $group.group_type -join ", `n" }
		$i++
	}

	Write-Host "Collecting Group Expressions..." -Foregroundcolor Green
	$rawVmList = Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/search/query?query=resource_type:virtualmachine"
	$GetGroups = ((Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$SourceDomain/groups") | Where-Object { $_._system_owned -match 'False' }).expression
	$expressions = $GetGroups
	$nestedExpressions = ($GetGroups | Where-Object { $_.expressions }).expressions
	$expressionsArray = @()
	foreach ($expression in $expressions) {
		$tempObj = New-Object psobject -Property @{
			resource_type        = $expression.resource_type
			member_type          = $expression.member_type
			operator             = $expression.operator
			scope_operator       = $expression.scope_operator
			key                  = $expression.key
			value                = $expression.value
			conjunction_operator = $expression.conjunction_operator
			paths                = $expression.paths -join ", `n"
			external_ids         = $null
			ip_addresses         = $expression.ip_addresses -join ", `n"
			mac_addresses        = $expression.mac_addresses -join ", `n"
			nestedExpressions    = $expression.expressions.count
			isNested             = $false
			parent_path          = $expression.parent_path
			id                   = $expression.id
		}
		
		if ($expression.external_ids) {
			$idarray = @()
			foreach ($id in $expression.external_ids) {
				$matchedVm = $rawVmList | Where-Object { $_.external_id -eq $id }
				if ($matchedVm) {
					$idarray += $matchedVm.display_name
				}
				else {
					$uri = "/$srcapipath/api/v1/search/query?query=external_id:$id"
					$idarray += (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri $uri).display_name
				}
			}
			$tempObj.external_ids = $idarray -join ", `n"
		}
		$expressionsArray += $tempObj
	}

	foreach ($expression in $nestedExpressions) {
		$tempObj = New-Object psobject -Property @{
			resource_type      = $expression.resource_type
			member_type        = $expression.member_type
			operator           = $expression.operator
			scope_operator     = $expression.scope_operator
			key                = $expression.key
			value              = $expression.value
			conjuctionOperator = $expression.conjuctionOperator
			paths              = $expression.paths -join ", `n"
			external_ids       = $null
			ip_addresses       = $expression.ip_addresses -join ", `n"
			mac_addresses      = $expression.mac_addresses -join ", `n"
			nestedExpressions  = $expression.expressions.count
			isNested           = $true
			parent_path        = $expression.parent_path
			id                 = $expression.id
		}
		
		if ($expression.external_ids) {
			$idarray = @()
			foreach ($id in $expression.external_ids) {
				$matchedVm = $rawVmList | Where-Object { $_.external_id -eq $id }
				if ($matchedVm) {
					$idarray += $matchedVm.display_name
				}
				else {
					$uri = "/$srcapipath/api/v1/search/query?query=external_id:$id"
					$idarray += (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri $uri).display_name
				}
			}
			$tempObj.external_ids = $idarray -join ", `n"
		}
		$expressionsArray += $tempObj
	} 

	Write-Host "Collecting Services..." -Foregroundcolor Green
	$collectedServices = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/services?default_service=false")
	$servicesArray = @()
	Foreach ($service in $collectedServices) {
		$Tags = $null
		$tempObj = New-Object psobject -Property @{
			resource_type   = $service.resource_type
			service_entries = $service.service_entries.count
			id              = $service.id
			display_name    = $service.display_name
			path            = $service.path
			tags            = ""
			_create_user    = $service._create_user
		}
		if ($service.tags) {
			$TagAndScopeArray = @()
			Foreach ($tag in $service.tags) {
				$TagAndScopeArray += $tag.scope + "|" + $tag.tag
			}
			$Tags = $TagAndScopeArray -join ", `n"
		}
		$tempObj.tags = $Tags
		$servicesArray += $tempObj
	}

	Write-Host "Collecting Service Entries..." -Foregroundcolor Green
	$serviceEntries = ($collectedServices | Where-Object { $_.service_entries }).service_entries
	$serviceEntriesArray = @()
	Foreach ($entry in $serviceEntries) {
		$tempObj = New-Object psobject -Property @{
			resource_type     = $entry.resource_type
			l4_protocol       = $entry.l4_protocol
			source_ports      = $entry.source_ports -join ", "	
			destination_ports = $entry.destination_ports -join ", "
			id                = $entry.id
			display_name      = $entry.display_name
			protocol_number   = $entry.protocol_number
			alg               = $entry.alg
			nested_service_path = $entry.nested_service_path
			ether_type        = $entry.eth		
			path                = $entry.path
			parent_path         = $entry.parent_path
			_create_user        = $entry._create_user
		}
		$serviceEntriesArray += $tempObj
	}

	Write-Host "Collecting Context Profiles..." -Foregroundcolor Green
	$GetContextProfiles = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/context-profiles/")
	$FilteredContextProfiles = $GetContextProfiles | Where-Object { $_._system_owned -match "False" }

	Write-Host "Collecting Custom Attributes (FQDNs / URLs)..." -Foregroundcolor Green
	$GetAttributes = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/context-profiles/attributes?attribute_source=CUSTOM").attributes
	$i = 0
	Foreach ($attribute in $GetAttributes) {
		$value = $attribute.value -join "`n"
		$GetAttributes[$i].value = $value
		if ($attribute.metadata) {
			$metadata = $attribute.metadata.key + " | " + $attribute.metadata.value
			$GetAttributes[$i].metadata = $metadata
		}
		$i++
	}

	Write-Host "Collecting Security Policies..." -Foregroundcolor Green
	$Policies = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$SourceDomain/security-policies")
	$i = 0
	Foreach ($Policy in $Policies) {
		$scope = ($policy.scope -Replace ".*/groups/") -join ", `n"
		$Policies[$i].scope = $scope
		$i++
	}

	Write-Host "Collecting DFW Firewall Rules..." -Foregroundcolor Green
	$Rules = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/search/query?query=resource_type:Rule AND parent_path:(*security-policies*)")
	$i = 0
	Foreach ($Rule in $Rules) {
		$destGroups = ($Rule.destination_groups -Replace ".*/groups/") -join ", `n"
		$Rules[$i].destination_groups = $destGroups
		
		$srcGroups = ($Rule.source_groups -Replace ".*/groups/") -join ", `n"
		$Rules[$i].source_groups = $srcGroups
		
		$scope = ($Rule.scope -Replace ".*/groups/") -join ", `n"
		$Rules[$i].scope = $scope
		
		$profiles = $Rule.Profiles -join ", `n"
		$Rules[$i].profiles = $profiles
		
		$services = ($Rule.services -Replace "/$srcinfrapath/services/") -join ", `n"
		$Rules[$i].services = $services
		
		$i++
	}

	Write-Host "Exporting discovery reports to $ReportFolder..." -Foregroundcolor Green
	$FilteredGroups | Export-Csv $ReportFolder\Groups_$date.csv -NoTypeInformation 
	$expressionsArray | Sort-Object parent_path | Export-Csv $ReportFolder\Expressions_$date.csv -NoTypeInformation
	$servicesArray | Export-Csv $ReportFolder\Services_$date.csv -NoTypeInformation
	$serviceEntriesArray | Export-Csv $ReportFolder\ServiceEntries_$date.csv -NoTypeInformation
	$FilteredContextProfiles | Export-Csv $ReportFolder\ContextProfiles_$date.csv -NoTypeInformation
	$GetAttributes | Export-Csv $ReportFolder\Attributes_$date.csv -NoTypeInformation
	$Policies | Export-Csv $ReportFolder\SecurityPolicies_$date.csv -NoTypeInformation
	$Rules | Export-Csv $ReportFolder\Rules_$date.csv -NoTypeInformation

	Write-Host "Discovery Complete!" -Foregroundcolor Green
}

Function Get-NsxVersions {
	$srcVersionResp = Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/api/v1/node/version" -PassThruError
	if ($srcVersionResp -and -not $srcVersionResp.IsError -and $srcVersionResp.product_version) {
		$script:SourceVersion = $srcVersionResp.product_version
	} else {
		$script:SourceVersion = "Unknown"
	}
	
	$dstVersionResp = Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/api/v1/node/version" -PassThruError
	if ($dstVersionResp -and -not $dstVersionResp.IsError -and $dstVersionResp.product_version) {
		$script:DestinationVersion = $dstVersionResp.product_version
	} else {
		$script:DestinationVersion = "Unknown"
	}
}

# ---------------------------------------------------------------------------
# Selective Security Policy migration (menu option 11 -> Select)
# ---------------------------------------------------------------------------

# Write a [PolicySelect] entry to the log file and optionally to the console.
Function Write-PolicySelectLog {
	param (
		[string]$Message,
		[ValidateSet('Info', 'Warning', 'Error')][string]$Level = 'Info',
		[switch]$Console,
		[string]$Color = ''
	)
	Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] [PolicySelect] [" + $Level.ToUpper() + "] " + $Message)
	if ($Console) {
		$fg = if ($Color) { $Color } else { switch ($Level) { 'Warning' { 'Yellow' } 'Error' { 'Red' } default { 'Cyan' } } }
		Write-Host $Message -ForegroundColor $fg
	}
}

# Return the last segment of an NSX policy path (the object ID).
Function Get-PathLeafId {
	param ([string]$Path)
	return ($Path -split '/')[-1]
}

# Collect the selectable (non-default, non-system) source Security Policies across all mapped domains.
Function Get-SecurityPolicyCatalog {
	$catOrder = @{ 'Ethernet' = 0; 'Emergency' = 1; 'Infrastructure' = 2; 'Environment' = 3; 'Application' = 4 }
	$rows = [System.Collections.Generic.List[object]]::new()
	foreach ($Domain in $DomainMap) {
		if (-not $Domain) { continue }
		$srcPols = (Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$($Domain.SourceDomainID)/security-policies") | Where-Object { $_.is_default -match "False" -and $_._system_owned -match "False" }
		$dstPols = (Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $Domain.DestinationDomainID -ObjectType 'securitypolicy')/security-policies") | Where-Object { $_.is_default -match "False" -and $_._system_owned -match "False" }
		$dstIds = @($dstPols | ForEach-Object { $_.id })
		foreach ($p in @($srcPols)) {
			if (-not $p) { continue }
			$atDest = if ($dstIds -ccontains ($Prefix + $p.id)) { if ($Prefix) { 'Yes (prefixed)' } else { 'Yes' } } else { 'No' }
			$modified = if ($p._last_modified_time) { (Get-Date "1970-01-01T00:00:00Z").AddMilliseconds([long]$p._last_modified_time).ToLocalTime().ToString("yyyy-MM-dd HH:mm") } else { '' }
			$rows.Add([PSCustomObject][ordered]@{
					Index         = 0
					Domain        = $Domain.SourceDomainID
					Category      = $p.category
					Sequence      = [long]$p.sequence_number
					Name          = $p.display_name
					Id            = $p.id
					Rules         = $p.rule_count
					Scope         = ((@($p.scope) | Where-Object { $_ } | ForEach-Object { Get-PathLeafId $_ }) -join ', ')
					AtDestination = $atDest
					LastModified  = $modified
					Path          = $p.path
					ScopeRefs     = @($p.scope)
				})
		}
	}
	$sorted = @($rows | Sort-Object @{ Expression = { if ($catOrder.ContainsKey([string]$_.Category)) { $catOrder[[string]$_.Category] } else { 9 } } }, Sequence, Name)
	for ($i = 0; $i -lt $sorted.Count; $i++) { $sorted[$i].Index = $i + 1 }
	return , $sorted
}

# Let the user choose which Security Policies to migrate.
# Order of precedence: -SecurityPolicyNames / -SecurityPolicyFile, Out-GridView, numbered console list.
# Returns @{ Method = '...'; Policies = @(catalog rows) }, or $null if cancelled / nothing selected.
Function Select-SecurityPolicies {
	Write-Host "Collecting Security Policies from the source..." -ForegroundColor Cyan
	$catalog = Get-SecurityPolicyCatalog
	if ($catalog.Count -eq 0) {
		Write-PolicySelectLog -Message "No user-created Security Policies were found at the source for the mapped domain(s)." -Level Warning -Console
		return $null
	}
	Write-PolicySelectLog -Message "$($catalog.Count) selectable Security Policy(ies) found at the source."

	$method = $null
	$picked = @()

	# 1. Parameter / file input
	$requested = [System.Collections.Generic.List[string]]::new()
	if ($SecurityPolicyNames) { foreach ($n in $SecurityPolicyNames) { if ("$n".Trim()) { $requested.Add("$n".Trim()) } } }
	if ($SecurityPolicyFile) {
		if (Test-Path -PathType Leaf $SecurityPolicyFile) {
			foreach ($line in (Get-Content -Path $SecurityPolicyFile)) {
				$entry = "$line".Trim()
				if ($entry -and -not $entry.StartsWith('#')) { $requested.Add($entry) }
			}
		}
		else {
			Write-PolicySelectLog -Message "Security Policy file '$SecurityPolicyFile' was not found." -Level Error -Console
			return $null
		}
	}
	if ($requested.Count -gt 0) {
		$method = if ($SecurityPolicyFile) { "File ($SecurityPolicyFile)" } else { 'Parameter (-SecurityPolicyNames)' }
		$matchedList = [System.Collections.Generic.List[object]]::new()
		foreach ($entry in $requested) {
			$found = @($catalog | Where-Object { $_.Name -ieq $entry -or $_.Id -ieq $entry })
			if ($found.Count -eq 0) {
				Write-PolicySelectLog -Message "No source Security Policy matches '$entry' (by name or ID). It will be ignored." -Level Warning -Console
			}
			else {
				if (@($found | Select-Object -ExpandProperty Domain -Unique).Count -gt 1) {
					Write-PolicySelectLog -Message "'$entry' matches policies in more than one domain ($((@($found.Domain) | Select-Object -Unique) -join ', ')); all matches are selected." -Level Warning -Console
				}
				foreach ($f in $found) { $matchedList.Add($f) }
			}
		}
		$picked = @($matchedList)
	}
	else {
		# 2. Out-GridView (Windows desktop sessions)
		$gridAvailable = $IsWindows -and [Environment]::UserInteractive -and (Get-Command Out-GridView -ErrorAction SilentlyContinue)
		$gridDone = $false
		if ($gridAvailable) {
			Try {
				Write-Host "A selection window has opened. Select one or more Security Policies (Ctrl/Shift-click) and click OK. Cancel returns to the menu." -ForegroundColor Cyan
				$gridSel = $catalog | Select-Object Index, Domain, Category, Sequence, Name, Id, Rules, Scope, AtDestination, LastModified | Out-GridView -Title "vDefend Migrator - Select Security Policies to migrate (dependencies are included automatically)" -OutputMode Multiple
				$gridDone = $true
				$method = 'Interactive (grid)'
				$selIdx = @($gridSel | ForEach-Object { $_.Index })
				$picked = @($catalog | Where-Object { $selIdx -contains $_.Index })
			}
			Catch {
				Write-PolicySelectLog -Message "Out-GridView is not available in this session ($($_.Exception.Message)); using the console list instead." -Level Warning -Console
			}
		}
		# 3. Console list
		if (-not $gridDone) {
			$method = 'Interactive (console)'
			$filter = ''
			$done = $false
			while (-not $done) {
				$view = if ($filter) { @($catalog | Where-Object { "$($_.Name) $($_.Category) $($_.Domain) $($_.Id)" -like "*$filter*" }) } else { $catalog }
				Write-Host
				if ($filter) { Write-Host "Filter: '$filter' ($($view.Count) of $($catalog.Count) shown)" -ForegroundColor DarkCyan }
				$view | Format-Table Index, Domain, Category, Sequence, Name, Rules, AtDestination -AutoSize | Out-Host
				Write-Host "Enter numbers/ranges (e.g. 1,3,7-12), 'all' for every policy listed, '/text' to filter, '/' to clear the filter, or 'c' to cancel." -ForegroundColor Yellow
				$userInput = "$(Read-Host 'Selection')".Trim()
				if (-not $userInput) { continue }
				if ($userInput -ieq 'c') { $picked = @(); $done = $true; continue }
				if ($userInput -eq '/') { $filter = ''; continue }
				if ($userInput.StartsWith('/')) { $filter = $userInput.Substring(1).Trim(); continue }
				if ($userInput -ieq 'all') { $picked = @($view); $done = $true; continue }
				$indexes = [System.Collections.Generic.List[int]]::new()
				$valid = $true
				foreach ($token in ($userInput -split ',')) {
					$t = $token.Trim()
					if ($t -match '^\d+$') { $indexes.Add([int]$t) }
					elseif ($t -match '^(\d+)\s*-\s*(\d+)$') {
						$a = [int]$Matches[1]; $b = [int]$Matches[2]
						if ($a -gt $b) { $a, $b = $b, $a }
						for ($x = $a; $x -le $b; $x++) { $indexes.Add($x) }
					}
					elseif ($t) { $valid = $false }
				}
				$outOfRange = @($indexes | Where-Object { $_ -lt 1 -or $_ -gt $catalog.Count })
				if (-not $valid -or $outOfRange.Count -gt 0 -or $indexes.Count -eq 0) {
					Write-Host "Invalid selection '$userInput'. Use numbers between 1 and $($catalog.Count), ranges like 3-7, 'all', '/text' or 'c'." -ForegroundColor Red
					continue
				}
				$picked = @($catalog | Where-Object { $indexes -contains $_.Index })
				$done = $true
			}
		}
	}

	$picked = @($picked | Sort-Object Index -Unique)
	if ($picked.Count -eq 0) {
		Write-PolicySelectLog -Message "No Security Policies selected ($method). Nothing will be migrated." -Level Warning -Console
		return $null
	}
	Write-PolicySelectLog -Message "$($picked.Count) Security Policy(ies) selected via $($method):"
	foreach ($p in $picked) { Write-PolicySelectLog -Message "  Selected: [$($p.Domain)] '$($p.Name)' (ID: $($p.Id), Category: $($p.Category), Rules: $($p.Rules))" }
	return [PSCustomObject]@{ Method = $method; Policies = $picked }
}

# Work out every object the selected policies depend on, including nested groups/services.
Function Resolve-PolicyDependencies {
	param ([object[]]$Policies)

	Write-PolicySelectLog -Message "Resolving dependencies for $($Policies.Count) selected Security Policy(ies)..." -Console

	$ord = [System.StringComparer]::Ordinal
	$customKeys = @('CUSTOM_URL', 'DOMAIN_NAME')

	# ---- Load source data once, indexed by path / id -----------------------------------------
	$groupsByPath = [System.Collections.Generic.Dictionary[string, object]]::new($ord)
	$mappedSrcDomains = @{}
	foreach ($Domain in $DomainMap) {
		if (-not $Domain) { continue }
		$mappedSrcDomains[$Domain.SourceDomainID] = $Domain.DestinationDomainID
		foreach ($g in @(Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/domains/$($Domain.SourceDomainID)/groups")) {
			if ($g -and $g.path) { $groupsByPath[$g.path] = $g }
		}
	}
	$svcById = [System.Collections.Generic.Dictionary[string, object]]::new($ord)
	foreach ($s in @(Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/services")) { if ($s -and $s.id) { $svcById[$s.id] = $s } }
	$profById = [System.Collections.Generic.Dictionary[string, object]]::new($ord)
	foreach ($cp in @(Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/context-profiles/")) { if ($cp -and $cp.id) { $profById[$cp.id] = $cp } }
	$srcCustomAttrs = @{ CUSTOM_URL = @(); DOMAIN_NAME = @() }
	foreach ($a in @((Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/$srcinfrapath/context-profiles/attributes?attribute_source=CUSTOM").attributes)) {
		if ($a -and $customKeys -contains $a.key) { $srcCustomAttrs[$a.key] += @($a.value) }
	}
	$selectedPaths = @($Policies | ForEach-Object { $_.Path })
	$allRules = @(Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1/search/query?query=resource_type:Rule AND parent_path:(*security-policies*)") | Where-Object { $_ -and $selectedPaths -ccontains $_.parent_path }

	# ---- Destination lookups used for the [new] / [exists] preview ---------------------------
	$dstGroupIds = @{}
	foreach ($Domain in $DomainMap) {
		if (-not $Domain) { continue }
		$dstGroupIds[$Domain.SourceDomainID] = [System.Collections.Generic.HashSet[string]]::new([string[]]@((Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$(Get-DstScopeBase $Domain.DestinationDomainID)/groups") | Where-Object { $_ } | ForEach-Object { [string]$_.id }), $ord)
	}
	$dstSvcIds = [System.Collections.Generic.HashSet[string]]::new([string[]]@((Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/services") | Where-Object { $_ } | ForEach-Object { [string]$_.id }), $ord)
	$dstProfIds = [System.Collections.Generic.HashSet[string]]::new([string[]]@((Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/context-profiles/") | Where-Object { $_ } | ForEach-Object { [string]$_.id }), $ord)
	$dstAttrValues = @()
	foreach ($a in @((Invoke-NSXRequest -Method 'GET' -NsxManager $DestinationNsxManager -Username $DestinationUsername -Password $DestinationPassword -Uri "/$dstapipath/api/v1/$dstinfrapath/context-profiles/attributes?attribute_source=CUSTOM").attributes)) {
		if ($a -and $customKeys -contains $a.key) { $dstAttrValues += @($a.value | ForEach-Object { "$($a.key)|$_" }) }
	}
	$sharedScope = ($script:DestMode -eq 'project' -or $script:DestMode -eq 'vpc')

	# ---- Result collections ------------------------------------------------------------------
	$groupOrder = [System.Collections.Generic.List[string]]::new()
	$groupDone = [System.Collections.Generic.HashSet[string]]::new($ord)
	$svcOrder = [System.Collections.Generic.List[string]]::new()
	$svcDone = [System.Collections.Generic.HashSet[string]]::new($ord)
	$sysSvc = [System.Collections.Generic.List[string]]::new()
	$profOrder = [System.Collections.Generic.List[string]]::new()
	$attrs = @{ CUSTOM_URL = [System.Collections.Generic.List[string]]::new(); DOMAIN_NAME = [System.Collections.Generic.List[string]]::new() }
	$edges = [System.Collections.Generic.List[object]]::new()
	$unresolved = [System.Collections.Generic.List[object]]::new()
	$excluded = [System.Collections.Generic.List[object]]::new()
	$notes = [System.Collections.Generic.List[object]]::new()
	$noteKeys = [System.Collections.Generic.HashSet[string]]::new()
	$requiredBy = @{}
	$policyDeps = @{}

	# Helpers (nested functions share this function's variables)
	function Add-DepNote([string]$sev, [string]$type, [string]$name, [string]$msg) {
		if ($noteKeys.Add("$sev|$type|$name|$msg")) {
			$notes.Add([PSCustomObject]@{ Severity = $sev; ObjectType = $type; Name = $name; Message = $msg })
			$lvl = if ($sev -eq 'Info') { 'Info' } else { 'Warning' }
			Write-PolicySelectLog -Message "$type '$name': $msg" -Level $lvl
		}
	}
	function Add-Required([string]$key, [string]$pol) {
		if (-not $requiredBy.ContainsKey($key)) { $requiredBy[$key] = [System.Collections.Generic.HashSet[string]]::new() }
		[void]$requiredBy[$key].Add($pol)
	}
	function Add-PolicyDep([string]$polPath, [string]$type, [string]$name, [bool]$copied) {
		if (-not $policyDeps.ContainsKey($polPath)) { $policyDeps[$polPath] = [System.Collections.Generic.List[object]]::new() }
		$policyDeps[$polPath].Add([PSCustomObject]@{ ObjectType = $type; SourceName = $name; Copied = $copied })
	}
	function Add-Edge($pol, [string]$type, [string]$name, [string]$path, [string]$parent, [int]$depth, [string]$exists, [string]$kind) {
		$edges.Add([PSCustomObject]@{
				SelectedPolicy      = $pol.Name
				SelectedPolicyPath  = $pol.Path
				ObjectType          = $type
				Kind                = $kind
				SourceName          = $name
				SourcePath          = $path
				Parent              = $parent
				Depth               = $depth
				ExistsAtDestination = $exists
			})
	}
	function Add-Unresolved($pol, [string]$type, [string]$ref, [string]$parent, [string]$reason, [string]$action) {
		if (-not ($unresolved | Where-Object { $_.Reference -ceq $ref -and $_.ReferencedBy -eq "$($pol.Name) > $parent" })) {
			$unresolved.Add([PSCustomObject]@{ ObjectType = $type; Reference = $ref; ReferencedBy = "$($pol.Name) > $parent"; Reason = $reason; RecommendedAction = $action })
			Write-PolicySelectLog -Message "Unresolved $type reference '$ref' (referenced by $($pol.Name) > $parent): $reason" -Level Warning
		}
		Add-DepNote 'Warning' $type $ref "Referenced by policy '$($pol.Name)' ($parent) but $reason $action"
	}

	function Resolve-Group($pol, [string]$path, [string]$parent, [int]$depth, [System.Collections.Generic.HashSet[string]]$stack) {
		if ($depth -gt 50) { Add-DepNote 'Warning' 'Group' $path 'Nesting deeper than 50 levels; stopped resolving below this group.'; return }
		if ($stack.Contains($path)) {
			Add-DepNote 'Warning' 'Group' (Get-PathLeafId $path) "Circular group nesting detected ($parent). The cycle was not followed."
			return
		}
		$g = $null
		if ($groupsByPath.ContainsKey($path)) { $g = $groupsByPath[$path] }
		if (-not $g) {
			$srcDom = if ($path -match '/domains/([^/]+)/groups/') { $Matches[1] } else { '' }
			if ($srcDom -and -not $mappedSrcDomains.ContainsKey($srcDom)) {
				$probe = Invoke-NSXRequest -Method 'GET' -NsxManager $SourceNsxManager -Username $SourceUsername -Password $SourcePassword -Uri "/$srcapipath/api/v1$path" -PassThruError
				if ($probe -and -not $probe.IsError -and $probe.id) {
					Add-Unresolved $pol 'Group' $path $parent "is in source domain '$srcDom', which is not in the Domain Map." "Add a mapping for '$srcDom' (menu option 24) and re-run."
					return
				}
			}
			Add-Unresolved $pol 'Group' $path $parent 'was not found at the source.' 'Verify the reference at the source; the policy may be rejected by the destination.'
			return
		}
		$srcDom = if ($path -match '/domains/([^/]+)/groups/') { $Matches[1] } else { '' }
		$isSystem = ($g._system_owned -match 'True' -or $g._create_user -match 'system')
		$expectedId = if ($isSystem) { $g.id } else { $Prefix + $g.id }
		$exists = if ($dstGroupIds.ContainsKey($srcDom) -and $dstGroupIds[$srcDom].Contains($expectedId)) { 'Yes' } else { 'No' }
		$kind = if ($isSystem) { 'System (not migrated)' } elseif ($depth -gt 1) { 'Nested' } else { 'Direct' }
		Add-Edge $pol 'Group' $g.display_name $path $parent $depth $exists $kind
		Add-Required "Group|$($g.display_name)" $pol.Name
		if ($isSystem) {
			if (-not ($excluded | Where-Object { $_.SourcePath -ceq $path })) {
				$excluded.Add([PSCustomObject]@{ ObjectType = 'Group'; SourceName = $g.display_name; SourcePath = $path; ReferencedBy = "$($pol.Name) > $parent"; ExistsAtDestination = $exists })
				$sysMsg = "System-created group referenced by policy '$($pol.Name)'. System objects are not migrated."
				if ($exists -eq 'No') { Add-DepNote 'Warning' 'Group' $g.display_name "$sysMsg It does NOT exist at the destination, so the policy may be rejected." }
				else { Add-DepNote 'Info' 'Group' $g.display_name "$sysMsg It already exists at the destination." }
			}
			return
		}
		Add-PolicyDep $pol.Path 'Group' $g.display_name $true
		[void]$stack.Add($path)
		foreach ($expr in @($g.expression)) {
			if ($expr.resource_type -ne 'PathExpression') { continue }
			foreach ($child in @($expr.paths)) {
				if (-not $child) { continue }
				if ($child -match '/groups/') {
					Resolve-Group $pol $child "Group '$($g.display_name)'" ($depth + 1) $stack
				}
				else {
					Add-DepNote 'Info' 'Group' $g.display_name "Has static path member '$child'. Segments, segment ports and other infrastructure objects are not migrated by this tool; make sure it exists at the destination."
				}
			}
		}
		[void]$stack.Remove($path)
		if ($groupDone.Add($path)) { $groupOrder.Add($path) }   # post-order: nested children are always added first
	}

	function Resolve-Service($pol, [string]$id, [string]$parent, [int]$depth, [System.Collections.Generic.HashSet[string]]$stack) {
		if ($depth -gt 50) { return }
		if ($stack.Contains($id)) { Add-DepNote 'Warning' 'Service' $id "Circular service nesting detected ($parent). The cycle was not followed."; return }
		$s = $null
		if ($svcById.ContainsKey($id)) { $s = $svcById[$id] }
		if (-not $s) {
			Add-Unresolved $pol 'Service' $id $parent 'was not found at the source.' 'Verify the reference at the source; the policy may be rejected by the destination.'
			return
		}
		$isSystem = ($s._system_owned -match 'True')
		$isDefault = ($s.is_default -eq $true)
		if ($isSystem) {
			$exists = if ($dstSvcIds.Contains($id) -or ($sharedScope -and (Get-DefaultScopeSystemServiceIds) -ccontains $id)) { 'Yes' } else { 'No' }
			Add-Edge $pol 'Service' $s.display_name $s.path $parent $depth $exists 'System'
			Add-Required "Service|$($s.display_name)" $pol.Name
			if (-not $sysSvc.Contains($id)) { $sysSvc.Add($id) }
			return
		}
		if ($isDefault) {
			$expected = if ($script:DestMode -eq 'project') { $Prefix + $id } else { $id }
			$exists = if ($dstSvcIds.Contains($expected)) { 'Yes' } else { 'No' }
			Add-Edge $pol 'Service' $s.display_name $s.path $parent $depth $exists 'Default'
			Add-Required "Service|$($s.display_name)" $pol.Name
			return
		}
		$exists = if ($dstSvcIds.Contains($Prefix + $id)) { 'Yes' } else { 'No' }
		Add-Edge $pol 'Service' $s.display_name $s.path $parent $depth $exists $(if ($depth -gt 1) { 'Nested' } else { 'Direct' })
		Add-Required "Service|$($s.display_name)" $pol.Name
		Add-PolicyDep $pol.Path 'Service' $s.display_name $true
		[void]$stack.Add($id)
		foreach ($entry in @($s.service_entries)) {
			if ($entry.nested_service_path) {
				Resolve-Service $pol (Get-PathLeafId $entry.nested_service_path) "Service '$($s.display_name)'" ($depth + 1) $stack
			}
		}
		[void]$stack.Remove($id)
		if ($svcDone.Add($id)) { $svcOrder.Add($id) }
	}

	function Resolve-Profile($pol, [string]$id, [string]$parent) {
		$cp = $null
		if ($profById.ContainsKey($id)) { $cp = $profById[$id] }
		if (-not $cp) {
			Add-Unresolved $pol 'Context Profile' $id $parent 'was not found at the source.' 'Verify the reference at the source; the policy may be rejected by the destination.'
			return
		}
		if ($cp._system_owned -match 'True') {
			Add-Edge $pol 'Context Profile' $cp.display_name $cp.path $parent 1 'Yes' 'System'
			Add-Required "Context Profile|$($cp.display_name)" $pol.Name
			return
		}
		$exists = if ($dstProfIds.Contains($Prefix + $id)) { 'Yes' } else { 'No' }
		Add-Edge $pol 'Context Profile' $cp.display_name $cp.path $parent 1 $exists 'Direct'
		Add-Required "Context Profile|$($cp.display_name)" $pol.Name
		Add-PolicyDep $pol.Path 'Context Profile' $cp.display_name $true
		if (-not $profOrder.Contains($id)) { $profOrder.Add($id) }
		foreach ($attr in @($cp.attributes)) {
			if ($customKeys -notcontains $attr.key) { continue }
			foreach ($v in @($attr.value)) {
				if (-not $v -or $srcCustomAttrs[$attr.key] -notcontains $v) { continue }   # only custom (user-defined) values
				$attrName = "$($attr.key): $v"
				$attrExists = if ($dstAttrValues -contains "$($attr.key)|$v") { 'Yes' } else { 'No' }
				Add-Edge $pol 'Custom Attribute' $attrName '' "Context Profile '$($cp.display_name)'" 2 $attrExists 'Nested'
				Add-Required "Custom Attribute|$attrName" $pol.Name
				Add-PolicyDep $pol.Path 'Custom Attribute' $attrName $true
				if (-not $attrs[$attr.key].Contains($v)) { $attrs[$attr.key].Add($v) }
			}
		}
	}

	# ---- Walk every selected policy ----------------------------------------------------------
	foreach ($pol in $Policies) {
		Add-Required "Security Policy|$($pol.Name)" '(selected)'
		foreach ($ref in @($pol.ScopeRefs)) {
			if ($ref -and $ref -match '/groups/') { Resolve-Group $pol $ref 'Policy scope (Applied To)' 1 ([System.Collections.Generic.HashSet[string]]::new($ord)) }
		}
		$polRules = @($allRules | Where-Object { $_.parent_path -ceq $pol.Path })
		Write-PolicySelectLog -Message "Policy '$($pol.Name)': $($polRules.Count) rule(s) to scan."
		foreach ($rule in $polRules) {
			$ruleLabel = "Rule '$($rule.display_name)'"
			foreach ($pair in @(@('source_groups', 'source'), @('destination_groups', 'destination'), @('scope', 'applied to'))) {
				foreach ($ref in @($rule.($pair[0]))) {
					if ($ref -and $ref -match '/groups/') { Resolve-Group $pol $ref "$ruleLabel ($($pair[1]))" 1 ([System.Collections.Generic.HashSet[string]]::new($ord)) }
				}
			}
			foreach ($ref in @($rule.services)) {
				if ($ref -and $ref -match '/services/') { Resolve-Service $pol (Get-PathLeafId $ref) $ruleLabel 1 ([System.Collections.Generic.HashSet[string]]::new($ord)) }
			}
			foreach ($ref in @($rule.profiles)) {
				if ($ref -and $ref -match '/context-profiles/') { Resolve-Profile $pol (Get-PathLeafId $ref) $ruleLabel }
			}
		}
	}

	# Log the dependency chains
	foreach ($e in $edges) {
		Write-PolicySelectLog -Message ("  Dependency: {0} '{1}' [{2}] <- {3} <- policy '{4}' (exists at destination: {5})" -f $e.ObjectType, $e.SourceName, $e.Kind, $e.Parent, $e.SelectedPolicy, $e.ExistsAtDestination)
	}

	$result = [PSCustomObject]@{
		GroupPaths       = [string[]]$groupOrder.ToArray()
		ServiceIds       = [string[]]$svcOrder.ToArray()
		SystemServiceIds = [string[]]$sysSvc.ToArray()
		ProfileIds       = [string[]]$profOrder.ToArray()
		Attributes       = @{ CUSTOM_URL = [string[]]$attrs['CUSTOM_URL'].ToArray(); DOMAIN_NAME = [string[]]$attrs['DOMAIN_NAME'].ToArray() }
		Edges            = $edges
		Unresolved       = $unresolved
		ExcludedSystem   = $excluded
		Notes            = $notes
		RequiredBy       = $requiredBy
		PolicyDeps       = $policyDeps
	}
	$nestedGroups = @($edges | Where-Object { $_.ObjectType -eq 'Group' -and $_.Kind -eq 'Nested' } | Select-Object -ExpandProperty SourcePath -Unique).Count
	$nestedSvcs = @($edges | Where-Object { $_.ObjectType -eq 'Service' -and $_.Kind -eq 'Nested' } | Select-Object -ExpandProperty SourcePath -Unique).Count
	$attrCount = $result.Attributes['CUSTOM_URL'].Count + $result.Attributes['DOMAIN_NAME'].Count
	Write-PolicySelectLog -Message "Dependency resolution complete: $($result.GroupPaths.Count) group(s) ($nestedGroups nested), $($result.ServiceIds.Count) custom service(s) ($nestedSvcs nested), $($result.SystemServiceIds.Count) system service(s), $($result.ProfileIds.Count) context profile(s), $attrCount custom attribute(s); $($unresolved.Count) unresolved, $($excluded.Count) system object(s) excluded."
	return $result
}

# Write the dependency edges to CSV (retrying while the file is open).
Function Export-PolicyDependencyCsv {
	param ($Dependencies)
	if (-not $Dependencies.Edges -or $Dependencies.Edges.Count -eq 0) { return }
	$rows = $Dependencies.Edges | Select-Object SelectedPolicy, ObjectType, Kind, SourceName, SourcePath, Parent, Depth, ExistsAtDestination
	$exportsuceeds = $false
	Do {
		Try {
			$rows | Export-Csv -Path $PolicyDependencyOutput -NoTypeInformation
			$exportsuceeds = $true
		}
		Catch [System.IO.IOException] {
			Write-Host "Error! The $PolicyDependencyOutput file is open. Please close the file. Hit enter to resume the script AFTER the file is closed." -ForegroundColor Yellow
			Read-Host
		}
		Catch {
			Write-Host "An error occurred while attempting to write to $PolicyDependencyOutput. Resolve this issue before continuing." -ForegroundColor Red
			Read-Host
		}
	} Until ($exportsuceeds)
	Write-PolicySelectLog -Message "Dependency report exported to $PolicyDependencyOutput" -Console -Color Green
}

# Show the selected policies with their dependency tree and ask for confirmation. Returns $true to proceed.
Function Show-PolicyDependencyPreview {
	param ($Selection, $Dependencies)
	$pols = @($Selection.Policies)
	$edges = @($Dependencies.Edges)
	$maxTreeLines = 400

	Write-Host
	Write-Host "================ Selected Security Policies & Dependencies ================" -ForegroundColor Green
	if ($edges.Count -gt $maxTreeLines) {
		Write-Host "($($edges.Count) dependency entries - showing a per-policy summary only. The full tree is in $PolicyDependencyOutput.)" -ForegroundColor DarkGray
	}
	foreach ($p in $pols) {
		$pe = @($edges | Where-Object { $_.SelectedPolicyPath -ceq $p.Path })
		$statusTag = if ($p.AtDestination -like 'Yes*') { '[exists - sync checked]' } else { '[new]' }
		Write-Host
		Write-Host "Policy: [$($p.Domain)] $($p.Name)  ($($p.Category), $($p.Rules) rule(s)) $statusTag" -ForegroundColor Cyan
		if ($edges.Count -gt $maxTreeLines) {
			foreach ($t in ($pe | Group-Object ObjectType)) { Write-Host "    $($t.Name): $(@($t.Group | Select-Object -ExpandProperty SourceName -Unique).Count)" -ForegroundColor White }
			continue
		}
		if ($pe.Count -eq 0) { Write-Host "    (no group, service or profile dependencies)" -ForegroundColor DarkGray }
		$shown = [System.Collections.Generic.HashSet[string]]::new()
		foreach ($e in $pe) {
			$lineKey = "$($e.ObjectType)|$($e.SourceName)|$($e.Parent)"
			if (-not $shown.Add($lineKey)) { continue }
			$indent = '    ' + ('  ' * ([math]::Max(0, $e.Depth - 1)))
			$arrow = if ($e.Depth -gt 1) { '└─ ' } else { '' }
			if ($e.Kind -like 'System*' -or $e.Kind -eq 'Default') {
				$tag = if ($e.ExistsAtDestination -eq 'Yes') { '[system - referenced]' } else { '[system - MISSING at destination]' }
				$color = if ($e.ExistsAtDestination -eq 'Yes') { 'DarkGray' } else { 'Yellow' }
			}
			elseif ($e.ExistsAtDestination -eq 'Yes') { $tag = '[exists - sync checked]'; $color = 'DarkCyan' }
			else { $tag = '[new]'; $color = 'Green' }
			$via = if ($e.Depth -eq 1) { "  <- $($e.Parent)" } else { '' }
			Write-Host "$indent$arrow$($e.ObjectType): $($e.SourceName) $tag$via" -ForegroundColor $color
		}
	}

	# Totals
	$uniq = @($edges | Where-Object { $_.Kind -notlike 'System*' -and $_.Kind -ne 'Default' } | Sort-Object ObjectType, SourceName -Unique)
	$newCount = @($uniq | Where-Object { $_.ExistsAtDestination -ne 'Yes' }).Count
	$existCount = @($uniq | Where-Object { $_.ExistsAtDestination -eq 'Yes' }).Count
	$nestedGroups = @($edges | Where-Object { $_.ObjectType -eq 'Group' -and $_.Kind -eq 'Nested' } | Select-Object -ExpandProperty SourcePath -Unique).Count
	$nestedSvcs = @($edges | Where-Object { $_.ObjectType -eq 'Service' -and $_.Kind -eq 'Nested' } | Select-Object -ExpandProperty SourcePath -Unique).Count
	$attrCount = $Dependencies.Attributes['CUSTOM_URL'].Count + $Dependencies.Attributes['DOMAIN_NAME'].Count
	$summary = "$($pols.Count) polic(ies) -> $($Dependencies.GroupPaths.Count) group(s) ($nestedGroups nested), $($Dependencies.ServiceIds.Count) service(s) ($nestedSvcs nested), $($Dependencies.SystemServiceIds.Count) system service(s), $($Dependencies.ProfileIds.Count) context profile(s), $attrCount custom attribute(s). $newCount new, $existCount already at the destination (sync status will be checked)."
	Write-Host
	Write-Host "Summary: $summary" -ForegroundColor Green
	Write-Host "Sync Mode: $SyncMode$(if ($Prefix) { "  |  Prefix: $Prefix" })" -ForegroundColor DarkGray

	if ($Dependencies.Unresolved.Count -gt 0) {
		Write-Host
		Write-Host "Unresolved references ($($Dependencies.Unresolved.Count)) - the affected policies may be rejected by the destination:" -ForegroundColor Yellow
		foreach ($u in $Dependencies.Unresolved) { Write-Host "  - $($u.ObjectType) '$($u.Reference)' (by $($u.ReferencedBy)): $($u.Reason)" -ForegroundColor Yellow }
	}
	$missingSys = @($Dependencies.ExcludedSystem | Where-Object { $_.ExistsAtDestination -ne 'Yes' })
	if ($missingSys.Count -gt 0) {
		Write-Host
		Write-Host "System objects that are referenced but NOT present at the destination ($($missingSys.Count)):" -ForegroundColor Yellow
		foreach ($m in $missingSys) { Write-Host "  - $($m.ObjectType) '$($m.SourceName)' (by $($m.ReferencedBy))" -ForegroundColor Yellow }
	}
	Write-Host "============================================================================" -ForegroundColor Green

	Export-PolicyDependencyCsv -Dependencies $Dependencies

	$answer = "$(Read-Host 'Proceed with migrating the selected Security Policies and their dependencies? [Y/N]')".Trim()
	$proceed = $answer -match '^[Yy]'
	Write-PolicySelectLog -Message "Preview summary: $summary User response: '$answer' ($(if ($proceed) { 'proceeding' } else { 'cancelled' }))."
	return $proceed
}

# Migrate the selected policies: dependencies first (children before parents), then the policies themselves.
Function Invoke-CopySelectedSecurityPolicies {
	param ($Selection, $Dependencies)

	$pols = @($Selection.Policies)
	$resultStart = $script:MigrationResults.Count
	$selEntry = [PSCustomObject]@{
		Run          = $script:CurrentRun
		Action       = $script:CurrentAction
		Method       = $Selection.Method
		Started      = Get-Date
		Finished     = $null
		Policies     = $pols
		Dependencies = $Dependencies
		Skipped      = [System.Collections.Generic.List[object]]::new()
	}
	$script:PolicySelections.Add($selEntry)

	Write-PolicySelectLog -Message "Starting selective migration of $($pols.Count) Security Policy(ies) (selection: $($Selection.Method); SyncMode: $SyncMode; Prefix: '$Prefix'; Destination mode: $($script:DestMode))." -Console -Color Green
	foreach ($n in $Dependencies.Notes) { Add-MigrationNote -Severity $n.Severity -ObjectType $n.ObjectType -Name $n.Name -Message $n.Message }

	# Annotate every result recorded during this action with the selected policy (or policies) that required it
	$map = @{}
	foreach ($k in $Dependencies.RequiredBy.Keys) { $map[$k] = @($Dependencies.RequiredBy[$k]) }
	$script:RequiredByMap = $map

	Try {
		# Phase 1 - Groups (nested children first)
		if ($Dependencies.GroupPaths.Count -gt 0) {
			Write-PolicySelectLog -Message "Phase 1/5: Copying $($Dependencies.GroupPaths.Count) required group(s)..." -Console
			Invoke-CopyGroups -IncludeGroupPaths ([string[]]$Dependencies.GroupPaths)
		}
		else { Write-PolicySelectLog -Message "Phase 1/5: No custom groups required - skipped." -Console -Color DarkGray }

		# Phase 2 - Services (nested children first) and referenced system services
		if (($Dependencies.ServiceIds.Count + $Dependencies.SystemServiceIds.Count) -gt 0) {
			Write-PolicySelectLog -Message "Phase 2/5: Copying $($Dependencies.ServiceIds.Count) required service(s) and checking $($Dependencies.SystemServiceIds.Count) system service(s)..." -Console
			$svcIds = if ($Dependencies.ServiceIds.Count -gt 0) { [string[]]$Dependencies.ServiceIds } else { [string[]]::new(0) }
			$sysIds = if ($Dependencies.SystemServiceIds.Count -gt 0) { [string[]]$Dependencies.SystemServiceIds } else { [string[]]::new(0) }
			Invoke-CopyServices -IncludeServiceIds $svcIds -IncludeSystemServiceIds $sysIds
		}
		else { Write-PolicySelectLog -Message "Phase 2/5: No services required - skipped." -Console -Color DarkGray }

		# Phase 3 - Custom attributes used by the required context profiles
		$attrCount = $Dependencies.Attributes['CUSTOM_URL'].Count + $Dependencies.Attributes['DOMAIN_NAME'].Count
		if ($attrCount -gt 0) {
			Write-PolicySelectLog -Message "Phase 3/5: Copying $attrCount required custom attribute(s)..." -Console
			Invoke-CopyAttributes -IncludeAttributes $Dependencies.Attributes
		}
		else { Write-PolicySelectLog -Message "Phase 3/5: No custom attributes required - skipped." -Console -Color DarkGray }

		# Phase 4 - Context profiles
		if ($Dependencies.ProfileIds.Count -gt 0) {
			Write-PolicySelectLog -Message "Phase 4/5: Copying $($Dependencies.ProfileIds.Count) required context profile(s)..." -Console
			Invoke-CopyContextProfiles -IncludeProfileIds ([string[]]$Dependencies.ProfileIds)
		}
		else { Write-PolicySelectLog -Message "Phase 4/5: No custom context profiles required - skipped." -Console -Color DarkGray }

		# Pre-check - skip any policy whose dependency failed or was skipped (it would be rejected by NSX)
		$latest = @{}
		foreach ($r in @($script:MigrationResults | Select-Object -Skip $resultStart)) {
			$t = if ($r.ObjectType -like 'Service (*') { 'Service' } else { $r.ObjectType }
			$latest["$t|$($r.SourceName)"] = $r
		}
		$skipPaths = [System.Collections.Generic.List[string]]::new()
		foreach ($p in $pols) {
			$failedDeps = @()
			if ($Dependencies.PolicyDeps.ContainsKey($p.Path)) {
				foreach ($d in ($Dependencies.PolicyDeps[$p.Path] | Sort-Object ObjectType, SourceName -Unique)) {
					$k = "$($d.ObjectType)|$($d.SourceName)"
					if ($latest.ContainsKey($k) -and $latest[$k].Status -in 'Failed', 'Skipped') {
						$failedDeps += "$($d.ObjectType) '$($d.SourceName)' ($($latest[$k].Status): $($latest[$k].Detail))"
					}
				}
			}
			if ($failedDeps.Count -gt 0) {
				$skipPaths.Add($p.Path)
				$detail = "Not migrated because a required dependency was not migrated: $($failedDeps -join '; ')"
				Write-PolicySelectLog -Message "Security Policy '$($p.Name)' skipped. $detail" -Level Error -Console
				Add-MigrationResult -ObjectType 'Security Policy' -SourceName $p.Name -DestinationName ($Prefix + $p.Name) -Status 'Skipped' -Detail $detail
				$selEntry.Skipped.Add([PSCustomObject]@{ Policy = $p.Name; Reason = $detail })
			}
		}

		# Phase 5 - Security policies and rules
		$toCopy = @($pols | Where-Object { $skipPaths -cnotcontains $_.Path })
		if ($toCopy.Count -gt 0) {
			Write-PolicySelectLog -Message "Phase 5/5: Copying $($toCopy.Count) Security Policy(ies) and their rules$(if ($skipPaths.Count) { " ($($skipPaths.Count) skipped due to failed dependencies)" })..." -Console
			Invoke-CopySecurityPolicies -IncludePolicyPaths ([string[]]@($pols | ForEach-Object { $_.Path })) -SkipPolicyPaths ([string[]]$skipPaths.ToArray())
		}
		else { Write-PolicySelectLog -Message "Phase 5/5: All selected policies were skipped because of failed dependencies." -Level Error -Console }
	}
	Finally {
		$script:RequiredByMap = $null
		$selEntry.Finished = Get-Date
	}

	# Final summary
	$added = @($script:MigrationResults | Select-Object -Skip $resultStart)
	$polResults = @{}
	foreach ($r in ($added | Where-Object { $_.ObjectType -eq 'Security Policy' })) { $polResults[$r.SourceName] = $r.Status }
	$ok = @($pols | Where-Object { $polResults[$_.Name] -in 'Created', 'Updated' }).Count
	$upToDate = @($pols | Where-Object { $polResults[$_.Name] -eq 'Up To Date' }).Count
	$drift = @($pols | Where-Object { "$($polResults[$_.Name])" -like 'Drift*' }).Count
	$skipped = @($pols | Where-Object { $polResults[$_.Name] -eq 'Skipped' }).Count
	$failed = @($pols | Where-Object { $polResults[$_.Name] -eq 'Failed' -or -not $polResults.ContainsKey($_.Name) }).Count
	$depFailed = @($added | Where-Object { $_.ObjectType -ne 'Security Policy' -and $_.ObjectType -ne 'Rule' -and $_.Status -in 'Failed', 'Skipped' }).Count
	$color = if ($failed -or $skipped -or $depFailed) { 'Yellow' } else { 'Green' }
	Write-PolicySelectLog -Message "Selective migration complete: $($pols.Count) selected -> $ok created/updated, $upToDate up to date, $drift out of sync, $skipped skipped, $failed failed. Dependency objects failed/skipped: $depFailed." -Console -Color $color
	Write-Host
}

# ---------------------------------------------------------------------------
# HTML migration report
# ---------------------------------------------------------------------------

Function ConvertTo-HtmlSafe {
	param ($Text)
	return [System.Net.WebUtility]::HtmlEncode([string]$Text)
}

Function Get-StatusBadge {
	param ([string]$Status)
	$class = switch -Wildcard ($Status) {
		'Created' { 'badge-success' }
		'Updated' { 'badge-success' }
		'Enabled' { 'badge-success' }
		'Up To Date' { 'badge-neutral' }
		'Failed' { 'badge-danger' }
		'Skipped' { 'badge-warning' }
		'Drift*' { 'badge-warning' }
		default { 'badge-info' }
	}
	return "<span class=`"badge $class`">$(ConvertTo-HtmlSafe $Status)</span>"
}

# Build a sortable / searchable table. Row cells must already be HTML-safe.
Function ConvertTo-ReportTable {
	param (
		[string]$Id,
		[string[]]$Headers,
		[System.Collections.Generic.List[string[]]]$Rows,
		[string]$EmptyMessage = "No items to display."
	)
	if ($Rows.Count -eq 0) {
		return "<div class=`"no-results`">$(ConvertTo-HtmlSafe $EmptyMessage)</div>"
	}
	$sb = New-Object System.Text.StringBuilder
	[void]$sb.Append("<div class=`"search-container`"><input type=`"text`" class=`"search-input`" id=`"search-$Id`" placeholder=`"Search table...`" onkeyup=`"filterTableWithResults(this, '$Id')`"><span class=`"search-results`" id=`"results-$Id`"></span></div>")
	[void]$sb.Append("<div class=`"table-container`"><table class=`"data-table`" id=`"$Id`"><thead><tr>")
	for ($c = 0; $c -lt $Headers.Count; $c++) {
		[void]$sb.Append("<th class=`"sortable`" onclick=`"sortTableByColumn('$Id', $c)`">$(ConvertTo-HtmlSafe $Headers[$c])</th>")
	}
	[void]$sb.Append("</tr></thead><tbody>")
	foreach ($row in $Rows) {
		[void]$sb.Append("<tr>")
		foreach ($cell in $row) { [void]$sb.Append("<td>$cell</td>") }
		[void]$sb.Append("</tr>")
	}
	[void]$sb.Append("</tbody></table></div>")
	return $sb.ToString()
}

Function ConvertTo-MetricRows {
	param ([System.Collections.Specialized.OrderedDictionary]$Pairs)
	$sb = New-Object System.Text.StringBuilder
	foreach ($k in $Pairs.Keys) {
		[void]$sb.Append("<div class=`"metric-row`"><span class=`"metric-label`">$(ConvertTo-HtmlSafe $k):</span><span class=`"metric-value`">$(ConvertTo-HtmlSafe $Pairs[$k])</span></div>")
	}
	return $sb.ToString()
}

Function New-MigrationReportHtml {

	$generated = Get-Date
	$fmt = 'yyyy-MM-dd HH:mm:ss'
	$H = { param($t) ConvertTo-HtmlSafe $t }

	# ---- Reduce raw results to the latest outcome per object ---------------------------------
	$items = @()
	if ($script:MigrationResults.Count -gt 0) {
		$groups = $script:MigrationResults | Group-Object { "$($_.ObjectType)|$($_.SourceName)" }
		$items = @(foreach ($g in $groups) {
				$last = $g.Group[-1]
				$last | Add-Member -NotePropertyName Attempts -NotePropertyValue $g.Count -Force -PassThru
			})
	}
	$typeOrder = @('Group', 'Service', 'Service (System)', 'Service (Default)', 'Context Profile', 'Custom Attribute', 'Security Policy', 'Rule', 'Rule Enablement')
	$allTypes = @($items | ForEach-Object { $_.ObjectType } | Select-Object -Unique)
	$orderedTypes = @($typeOrder | Where-Object { $allTypes -contains $_ }) + @($allTypes | Where-Object { $typeOrder -notcontains $_ } | Sort-Object)

	$okStatuses = @('Created', 'Updated', 'Enabled')
	$cntCreated = @($items | Where-Object { $_.Status -eq 'Created' }).Count
	$cntUpdated = @($items | Where-Object { $_.Status -eq 'Updated' }).Count
	$cntEnabled = @($items | Where-Object { $_.Status -eq 'Enabled' }).Count
	$cntUpToDate = @($items | Where-Object { $_.Status -eq 'Up To Date' }).Count
	$failedItems = @($items | Where-Object { $_.Status -in 'Failed', 'Skipped' })
	$cntFailed = @($items | Where-Object { $_.Status -eq 'Failed' }).Count
	$cntSkipped = @($items | Where-Object { $_.Status -eq 'Skipped' }).Count
	$driftItems = @($items | Where-Object { $_.Status -like 'Drift*' })
	$dupItems = @($items | Where-Object { $_.Duplicate })
	$notes = @($script:MigrationNotes)
	$cntWarnings = $notes.Count

	# ---- Parameters --------------------------------------------------------------------------
	$secretParams = @('SourcePassword', 'DestinationPassword')
	$paramRows = [System.Collections.Generic.List[string[]]]::new()
	foreach ($p in $script:ScriptParamNames) {
		$val = Get-Variable -Name $p -Scope Script -ValueOnly -ErrorAction SilentlyContinue
		if ($val -is [System.Array]) { $val = $val -join ', ' }
		$bound = $script:BoundParamNames -contains $p
		if ($p -in $secretParams) {
			$display = if ($val) { '********' } else { '(not set)' }
			$origin = if ($bound) { 'Specified' } else { 'Prompted' }
		}
		else {
			$display = if ($null -eq $val -or "$val" -eq '') { '(not set)' } else { "$val" }
			$origin = if ($bound) { 'Specified' } else { 'Default' }
			$initial = $script:InitialParamValues[$p]
			if ($initial -is [System.Array]) { $initial = $initial -join ', ' }
			if ("$initial" -ne "$val") { $origin = 'Changed at runtime' }
		}
		$paramRows.Add([string[]]@("<strong>$(& $H $p)</strong>", (& $H $display), (& $H $origin)))
	}

	# ---- Environment / NSX info --------------------------------------------------------------
	$srcType = if ($SourceGlobal) { 'Global Manager' } else { 'Local Manager' }
	$dstType = if ($DestinationGlobal) { 'Global Manager' } else { 'Local Manager' }
	$dstScope = if ($DestinationGlobal) { 'Global Manager (global-infra)' } else {
		switch ($script:DestMode) {
			'vpc' { "$DestinationOrg / $DestinationProject / $DestinationVpc (VPC)" }
			'project' { "$DestinationOrg / $DestinationProject (Project)" }
			default { 'Default (infra)' }
		}
	}
	$srcInfo = [ordered]@{
		'IP / FQDN'      = $SourceNsxManager
		'NSX Version'    = $script:SourceVersion
		'Manager Type'   = $srcType
		'Username'       = $SourceUsername
		'Domain'         = $SourceDomain
	}
	$dstInfo = [ordered]@{
		'IP / FQDN'      = $DestinationNsxManager
		'NSX Version'    = $script:DestinationVersion
		'Manager Type'   = $dstType
		'Username'       = $DestinationUsername
		'Domain'         = $DestinationDomain
		'Destination Scope' = $dstScope
	}
	$toolInfo = [ordered]@{
		'Migrator Version'   = $script:ToolVersion
		'Session Started'    = $script:ReportStart.ToString($fmt)
		'Report Generated'   = $generated.ToString($fmt)
		'Session Duration'   = ('{0:hh\:mm\:ss}' -f ($generated - $script:ReportStart))
		'Run By'             = "$env:USERDOMAIN\$env:USERNAME on $env:COMPUTERNAME"
		'PowerShell Version' = $PSVersionTable.PSVersion.ToString()
		'Operating System'   = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
		'Prefix'             = $(if ($Prefix) { $Prefix } else { '(none)' })
		'Sync Mode'          = $SyncMode
		'Rules Disabled On Copy' = "$DisableRules"
		'Log File'           = $LogFileOutput
		'Drift Report (CSV)' = $DriftReportOutput
		'Group Members (CSV)' = $GrpMemberOutput
	}
	if ($script:PolicySelections.Count -gt 0) {
		$toolInfo['Policy Dependency Report (CSV)'] = $PolicyDependencyOutput
	}

	$domainRows = [System.Collections.Generic.List[string[]]]::new()
	foreach ($d in @($DomainMap)) {
		if ($d) { $domainRows.Add([string[]]@((& $H $d.SourceDomainID), (& $H $d.DestinationDomainID))) }
	}

	$historyRows = [System.Collections.Generic.List[string[]]]::new()
	foreach ($a in $script:ActionHistory) {
		$historyRows.Add([string[]]@(
				(& $H $a.Run), (& $H $a.Action), (& $H $a.Started.ToString($fmt)),
				(& $H ('{0:hh\:mm\:ss}' -f ($a.Finished - $a.Started))),
				(& $H $a.Objects), (& $H $a.Succeeded), (& $H $a.Failed), (& $H $a.Drift), (& $H $a.Notes)))
	}

	# ---- Overview: per-type summary ----------------------------------------------------------
	$typeRows = [System.Collections.Generic.List[string[]]]::new()
	$barHtml = New-Object System.Text.StringBuilder
	foreach ($t in $orderedTypes) {
		$ti = @($items | Where-Object { $_.ObjectType -eq $t })
		$tCreated = @($ti | Where-Object { $_.Status -eq 'Created' }).Count
		$tUpdated = @($ti | Where-Object { $_.Status -in 'Updated', 'Enabled' }).Count
		$tUpToDate = @($ti | Where-Object { $_.Status -eq 'Up To Date' }).Count
		$tFailed = @($ti | Where-Object { $_.Status -eq 'Failed' }).Count
		$tSkipped = @($ti | Where-Object { $_.Status -eq 'Skipped' }).Count
		$tDrift = @($ti | Where-Object { $_.Status -like 'Drift*' }).Count
		$typeRows.Add([string[]]@("<strong>$(& $H $t)</strong>", "$tCreated", "$tUpdated", "$tUpToDate", "$tFailed", "$tSkipped", "$tDrift", "$($ti.Count)"))
		$good = $tCreated + $tUpdated + $tUpToDate
		$pct = if ($ti.Count -gt 0) { [math]::Round(($good / $ti.Count) * 100, 1) } else { 0 }
		[void]$barHtml.Append("<div class=`"bar-item`"><div class=`"bar-label`"><span class=`"bar-label-text`">$(& $H $t)</span><span class=`"bar-label-value`">$good of $($ti.Count) in sync at destination ($pct%)</span></div><div class=`"bar-background`"><div class=`"bar-fill`" style=`"width: $pct%`"></div></div></div>")
	}

	# ---- Results tables (one collapsible section per type) -----------------------------------
	$resultsHtml = New-Object System.Text.StringBuilder
	$first = $true
	$secIdx = 0
	# The "Required By" column is only shown when a selective Security Policy migration ran this session
	$showRequiredBy = @($items | Where-Object { $_.RequiredBy }).Count -gt 0
	foreach ($t in $orderedTypes) {
		$secIdx++
		$ti = @($items | Where-Object { $_.ObjectType -eq $t } | Sort-Object SourceName)
		$rows = [System.Collections.Generic.List[string[]]]::new()
		foreach ($r in $ti) {
			$cells = [System.Collections.Generic.List[string]]::new()
			$cells.AddRange([string[]]@((& $H $r.SourceName), (& $H $r.DestinationName), (Get-StatusBadge $r.Status), (& $H $r.Duplicate), (& $H $r.Detail)))
			if ($showRequiredBy) { $cells.Add((& $H $r.RequiredBy)) }
			$cells.AddRange([string[]]@((& $H $r.Action), (& $H $r.Time.ToString($fmt)), "$($r.Attempts)"))
			$rows.Add($cells.ToArray())
		}
		$resultHeaders = if ($showRequiredBy) { @('Source Name', 'Destination Name', 'Status', 'Duplicate', 'Detail', 'Required By', 'Action', 'Time', 'Attempts') } else { @('Source Name', 'Destination Name', 'Status', 'Duplicate', 'Detail', 'Action', 'Time', 'Attempts') }
		$tbl = ConvertTo-ReportTable -Id "results-tbl-$secIdx" -Headers $resultHeaders -Rows $rows
		$active = if ($first) { ' active' } else { '' }
		$first = $false
		[void]$resultsHtml.Append("<div class=`"assessment-section`"><div class=`"assessment-header`" onclick=`"toggleAssessment('R$secIdx')`"><div><span class=`"assessment-title`">$(& $H $t)</span> <span class=`"assessment-count`">$($ti.Count)</span></div><span class=`"toggle-icon$active`" id=`"icon-R$secIdx`">&#9660;</span></div><div class=`"assessment-content$active`" id=`"content-R$secIdx`">$tbl</div></div>")
	}
	if ($orderedTypes.Count -eq 0) {
		[void]$resultsHtml.Append("<div class=`"no-results`">No objects were processed.</div>")
	}

	# ---- Issues (Failed / Skipped) -----------------------------------------------------------
	$issueRows = [System.Collections.Generic.List[string[]]]::new()
	foreach ($r in ($failedItems | Sort-Object ObjectType, SourceName)) {
		$action = if ($r.Status -eq 'Skipped' -and $r.Detail -like 'Not migrated because a required dependency*') {
			'Fix the dependency listed in the detail (see its own entry on this tab), then re-run option 11 and select this policy again.'
		}
		elseif ($r.Status -eq 'Skipped') {
			'Not supported at the destination as-is. Recreate manually (or adjust the object) if it is still required.'
		}
		else {
			'Correct the cause shown in the detail (missing dependency, unsupported setting, permissions), then re-run the matching Copy option. See the log file for the full API response.'
		}
		$issueRows.Add([string[]]@((& $H $r.ObjectType), (& $H $r.SourceName), (& $H $r.DestinationName), (Get-StatusBadge $r.Status), (& $H $r.Detail), (& $H $action), (& $H $r.Action)))
	}
	$issuesTable = ConvertTo-ReportTable -Id 'issues-tbl' -Headers @('Object Type', 'Source Name', 'Destination Name', 'Status', 'Error / Reason', 'Recommended Action', 'Action') -Rows $issueRows -EmptyMessage 'No objects failed or were skipped.'

	# ---- Sync / drift ------------------------------------------------------------------------
	$driftRows = [System.Collections.Generic.List[string[]]]::new()
	foreach ($r in ($driftItems | Sort-Object ObjectType, SourceName)) {
		$action = if ($r.Status -like '*&*') {
			'Changed at BOTH the source and the destination. The Migrator skipped it so neither change is overwritten; compare the two, reconcile manually, then re-run.'
		}
		elseif ($r.Status -like '*Destination*') {
			'Changed at the destination after it was migrated. The Migrator will not overwrite it in ReportOnly mode; review the differences and reconcile manually.'
		}
		else {
			'Changed at the source since the last sync. Re-run the Copy option with -SyncMode AutoUpdate to push the change, or update the destination manually.'
		}
		$driftRows.Add([string[]]@((& $H $r.ObjectType), (& $H $r.SourceName), (& $H $r.DestinationName), (Get-StatusBadge $r.Status),
				(& $H $r.SourceModified), (& $H $r.DestinationModified), (& $H $r.LastSync), (& $H $r.Detail), (& $H $action)))
	}
	$driftTable = ConvertTo-ReportTable -Id 'drift-tbl' -Headers @('Object Type', 'Source Name', 'Destination Name', 'Status', 'Source Last Modified', 'Destination Last Modified', 'Last Sync', 'Detail', 'Recommended Action') -Rows $driftRows -EmptyMessage 'All existing destination objects are in sync with the source.'

	# ---- Duplicates --------------------------------------------------------------------------
	$dupRows = [System.Collections.Generic.List[string[]]]::new()
	foreach ($r in ($dupItems | Sort-Object ObjectType, SourceName)) {
		$meaning = switch ($r.Duplicate) {
			'Duplicate' { 'An object with the same ID and display name already existed at the destination.' }
			'Duplicate-ID' { 'An object with the same ID (different name) already existed at the destination.' }
			'Duplicate-Name' { 'An object with the same display name (different ID) already existed at the destination.' }
			default { '' }
		}
		$dupRows.Add([string[]]@((& $H $r.ObjectType), (& $H $r.SourceName), (& $H $r.DestinationName), "<span class=`"badge badge-warning`">$(& $H $r.Duplicate)</span>", (& $H $meaning), (Get-StatusBadge $r.Status)))
	}
	$dupTable = ConvertTo-ReportTable -Id 'dup-tbl' -Headers @('Object Type', 'Source Name', 'Destination Name', 'Duplicate Type', 'Meaning', 'Migration Status') -Rows $dupRows -EmptyMessage 'No duplicate objects were detected during this session.'
	$preExisting = @($items | Where-Object { $_.Status -like 'Drift*' -and $_.LastSync -eq 'Never' })
	$dupNote = if ($Prefix) {
		"<div class=`"alert alert-info`">Objects copied with the prefix <strong>$(& $H $Prefix)</strong> that collide with an existing destination ID and/or name are tagged <code>Mig-*: Duplicate</code> at the destination so they can be found later.</div>"
	}
	else {
		"<div class=`"alert alert-warning`">No prefix was specified, so the Migrator does not tag duplicates; objects that already exist at the destination with the same ID are treated as existing objects and compared for drift (see Sync &amp; Drift). Use the <strong>Export Duplicates Report</strong> menu option for a full source/destination duplicate analysis.</div>"
	}
	$preExistingNote = ''
	if ($preExisting.Count -gt 0) {
		$preExistingNote = "<div class=`"alert alert-warning`"><strong>$($preExisting.Count) existing destination object(s)</strong> have never been synced by the Migrator (no Migrator-LastSync tag). They were not created by this tool and may be unrelated objects that share the same ID; review them on the Sync &amp; Drift tab.</div>"
	}

	# ---- Warnings / manual follow-up ---------------------------------------------------------
	$noteRows = [System.Collections.Generic.List[string[]]]::new()
	foreach ($n in $notes) {
		$sevClass = switch ($n.Severity) { 'Error' { 'badge-danger' } 'Warning' { 'badge-warning' } default { 'badge-info' } }
		$noteRows.Add([string[]]@("<span class=`"badge $sevClass`">$(& $H $n.Severity)</span>", (& $H $n.ObjectType), (& $H $n.Name), (& $H $n.Message), (& $H $n.Action), (& $H $n.Time.ToString($fmt))))
	}
	$noteTable = ConvertTo-ReportTable -Id 'notes-tbl' -Headers @('Severity', 'Object Type', 'Name', 'Message', 'Action', 'Time') -Rows $noteRows -EmptyMessage 'No warnings, automatic adjustments or manual follow-up items were recorded.'

	# ---- Selective Security Policy migrations ------------------------------------------------
	$selCount = $script:PolicySelections.Count
	$selHtml = New-Object System.Text.StringBuilder
	$selPolicyTotal = 0
	$selDepTotal = 0
	$selIdx = 0
	foreach ($sel in $script:PolicySelections) {
		$selIdx++
		$deps = $sel.Dependencies
		$selPolicyTotal += @($sel.Policies).Count
		# Latest outcome per object for this run
		$outcome = @{}
		foreach ($r in @($script:MigrationResults | Where-Object { $_.Run -eq $sel.Run })) {
			$t = if ($r.ObjectType -like 'Service (*') { 'Service' } else { $r.ObjectType }
			$outcome["$t|$($r.SourceName)"] = $r
		}

		$polRows = [System.Collections.Generic.List[string[]]]::new()
		foreach ($p in $sel.Policies) {
			$o = $outcome["Security Policy|$($p.Name)"]
			$statusCell = if ($o) { Get-StatusBadge $o.Status } else { Get-StatusBadge 'Not processed' }
			$detailCell = if ($o) { & $H $o.Detail } else { '' }
			$polRows.Add([string[]]@((& $H $p.Domain), "<strong>$(& $H $p.Name)</strong>", (& $H $p.Id), (& $H $p.Category), (& $H $p.Rules), (& $H $p.AtDestination), $statusCell, $detailCell))
		}
		$polTable = ConvertTo-ReportTable -Id "sel-pol-$selIdx" -Headers @('Domain', 'Policy', 'ID', 'Category', 'Rules', 'Existed Before Run', 'Outcome', 'Detail') -Rows $polRows

		# One row per unique dependency object (with every parent / policy that needed it)
		$depRows = [System.Collections.Generic.List[string[]]]::new()
		foreach ($grp in (@($deps.Edges) | Group-Object { "$($_.ObjectType)|$($_.SourceName)|$($_.SourcePath)" } | Sort-Object { $_.Group[0].ObjectType }, { $_.Group[0].SourceName })) {
			$e = $grp.Group[0]
			$parents = (@($grp.Group | ForEach-Object { $_.Parent }) | Select-Object -Unique) -join '; '
			$requiredBy = (@($grp.Group | ForEach-Object { $_.SelectedPolicy }) | Select-Object -Unique) -join ', '
			$minDepth = ($grp.Group | Measure-Object -Property Depth -Minimum).Minimum
			$o = $outcome["$($e.ObjectType)|$($e.SourceName)"]
			$statusCell = if ($o) { Get-StatusBadge $o.Status } elseif ($e.Kind -like 'System*' -or $e.Kind -eq 'Default') { "<span class=`"badge badge-neutral`">Referenced (system)</span>" } else { Get-StatusBadge 'Not processed' }
			$depRows.Add([string[]]@((& $H $e.ObjectType), (& $H $e.SourceName), (& $H $e.Kind), (& $H $parents), "$minDepth", (& $H $requiredBy), (& $H $e.ExistsAtDestination), $statusCell))
			$selDepTotal++
		}
		$depTable = ConvertTo-ReportTable -Id "sel-dep-$selIdx" -Headers @('Object Type', 'Source Name', 'Kind', 'Parent / Nested Under', 'Depth', 'Required By', 'Existed Before Run', 'Outcome') -Rows $depRows -EmptyMessage 'The selected policies have no group, service or context profile dependencies.'

		$refRows = [System.Collections.Generic.List[string[]]]::new()
		foreach ($u in @($deps.Unresolved)) {
			$refRows.Add([string[]]@((& $H $u.ObjectType), (& $H $u.Reference), (& $H $u.ReferencedBy), (& $H $u.Reason), (& $H $u.RecommendedAction)))
		}
		foreach ($x in @($deps.ExcludedSystem)) {
			$xAction = if ($x.ExistsAtDestination -eq 'Yes') { 'None - the object already exists at the destination.' } else { 'Create the object at the destination (system objects are not migrated), then re-run.' }
			$refRows.Add([string[]]@((& $H $x.ObjectType), (& $H $x.SourceName), (& $H $x.ReferencedBy), 'System-created object; not migrated.', (& $H $xAction)))
		}
		$refTable = ConvertTo-ReportTable -Id "sel-ref-$selIdx" -Headers @('Object Type', 'Reference', 'Referenced By', 'Reason', 'Recommended Action') -Rows $refRows -EmptyMessage 'All references were resolved.'

		$started = if ($sel.Started) { $sel.Started.ToString($fmt) } else { '' }
		$selMeta = [ordered]@{
			'Run'               = $sel.Run
			'Selection Method'  = $sel.Method
			'Started'           = $started
			'Policies Selected' = @($sel.Policies).Count
			'Groups'            = "$($deps.GroupPaths.Count)"
			'Services'          = "$($deps.ServiceIds.Count) custom, $($deps.SystemServiceIds.Count) system"
			'Context Profiles'  = "$($deps.ProfileIds.Count)"
			'Custom Attributes' = "$($deps.Attributes['CUSTOM_URL'].Count + $deps.Attributes['DOMAIN_NAME'].Count)"
			'Unresolved / System References' = "$(@($deps.Unresolved).Count) / $(@($deps.ExcludedSystem).Count)"
		}
		$activeSel = if ($selIdx -eq $selCount) { ' active' } else { '' }
		[void]$selHtml.Append("<div class=`"assessment-section`"><div class=`"assessment-header`" onclick=`"toggleAssessment('S$selIdx')`"><div><span class=`"assessment-title`">Run $(& $H $sel.Run): $(& $H $sel.Action)</span> <span class=`"assessment-count`">$(@($sel.Policies).Count)</span></div><span class=`"toggle-icon$activeSel`" id=`"icon-S$selIdx`">&#9660;</span></div><div class=`"assessment-content$activeSel`" id=`"content-S$selIdx`">")
		[void]$selHtml.Append("<div class=`"summary-card`">$(ConvertTo-MetricRows $selMeta)</div>")
		[void]$selHtml.Append("<h3>Selected Security Policies</h3>$polTable<h3>Dependencies</h3><p class=`"assessment-description`">Every object the selected policies need, including nested groups and services. Objects that already existed at the destination were checked for drift using the current Sync Mode.</p>$depTable<h3>Unresolved &amp; System References</h3>$refTable</div></div>")
	}

	# ---- Overall outcome banner --------------------------------------------------------------
	if ($cntFailed -gt 0) {
		$banner = "<div class=`"alert alert-danger`"><strong>Completed with errors:</strong> $cntFailed object(s) failed to migrate and $cntSkipped were skipped. See the <em>Issues</em> tab for details.</div>"
	}
	elseif ($cntSkipped -gt 0 -or $driftItems.Count -gt 0 -or $cntWarnings -gt 0) {
		$banner = "<div class=`"alert alert-warning`"><strong>Completed with items to review:</strong> $cntSkipped skipped, $($driftItems.Count) out of sync, $cntWarnings warning(s) / adjustment(s).</div>"
	}
	else {
		$banner = "<div class=`"alert alert-success`"><strong>Migration successful:</strong> all processed objects were migrated or are already in sync with the source.</div>"
	}

	$stat = {
		param($value, $label, $cls)
		"<div class=`"stat-box $cls`"><div class=`"stat-value`">$value</div><div class=`"stat-label`">$label</div></div>"
	}
	$statHtml = (& $stat $items.Count 'Objects Processed' '') +
	(& $stat $cntCreated 'Created' 'stat-success') +
	(& $stat ($cntUpdated + $cntEnabled) 'Updated / Enabled' 'stat-success') +
	(& $stat $cntUpToDate 'Already Up To Date' '') +
	(& $stat $cntFailed 'Failed' $(if ($cntFailed) { 'stat-danger' } else { '' })) +
	(& $stat $cntSkipped 'Skipped' $(if ($cntSkipped) { 'stat-warning' } else { '' })) +
	(& $stat $driftItems.Count 'Out of Sync (Drift)' $(if ($driftItems.Count) { 'stat-warning' } else { '' })) +
	(& $stat $dupItems.Count 'Duplicates' $(if ($dupItems.Count) { 'stat-warning' } else { '' })) +
	(& $stat $cntWarnings 'Warnings / Adjustments' $(if ($cntWarnings) { 'stat-warning' } else { '' }))

	$overviewTypeTable = ConvertTo-ReportTable -Id 'type-tbl' -Headers @('Object Type', 'Created', 'Updated / Enabled', 'Up To Date', 'Failed', 'Skipped', 'Out of Sync', 'Total') -Rows $typeRows -EmptyMessage 'No objects were processed.'
	$paramTable = ConvertTo-ReportTable -Id 'param-tbl' -Headers @('Parameter', 'Value', 'Origin') -Rows $paramRows
	$domainTable = ConvertTo-ReportTable -Id 'domain-tbl' -Headers @('Source Domain', 'Destination Domain') -Rows $domainRows -EmptyMessage 'No domain mappings.'
	$historyTable = ConvertTo-ReportTable -Id 'history-tbl' -Headers @('Run', 'Action', 'Started', 'Duration', 'Objects', 'Succeeded', 'Failed / Skipped', 'Out of Sync', 'Warnings') -Rows $historyRows -EmptyMessage 'No actions recorded.'

	$logo = 'PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0idXRmLTgiPz4KPCEtLSBHZW5lcmF0b3I6IEFkb2JlIElsbHVzdHJhdG9yIDI2LjIuMSwgU1ZHIEV4cG9ydCBQbHVnLUluIC4gU1ZHIFZlcnNpb246IDYuMDAgQnVpbGQgMCkgIC0tPgo8c3ZnIHZlcnNpb249IjEuMSIgaWQ9IkxheWVyXzEiIHhtbG5zPSJodHRwOi8vd3d3LnczLm9yZy8yMDAwL3N2ZyIgeG1sbnM6eGxpbms9Imh0dHA6Ly93d3cudzMub3JnLzE5OTkveGxpbmsiIHg9IjBweCIgeT0iMHB4IgoJIHZpZXdCb3g9IjAgMCAzNiAzNiIgc3R5bGU9ImVuYWJsZS1iYWNrZ3JvdW5kOm5ldyAwIDAgMzYgMzY7IiB4bWw6c3BhY2U9InByZXNlcnZlIj4KPHN0eWxlIHR5cGU9InRleHQvY3NzIj4KCS5zdDB7ZmlsbDojMDA5MURBO30KCS5zdDF7ZmlsbDojMUQ0MjhBO30KCS5zdDJ7ZmlsbDojMDBDMUQ1O30KPC9zdHlsZT4KPHBhdGggY2xhc3M9InN0MCIgZD0iTTI4LjIsMzAuNGMtMC4zLDAtMC41LTAuMi0wLjYtMC40Yy0wLjItMC40LDAtMC44LDAuMy0wLjljMy45LTEuOCw2LjQtNS43LDYuNC05LjljMC0yLjMtMC43LTQuNC0yLTYuMwoJYy0xLjMtMS44LTMtMy4yLTUuMS00Yy0wLjQtMC4xLTAuNi0wLjYtMC40LTAuOWMwLjEtMC40LDAuNi0wLjYsMC45LTAuNGMyLjMsMC45LDQuMywyLjQsNS44LDQuNWMxLjUsMi4xLDIuMyw0LjUsMi4zLDcuMQoJYzAsNC44LTIuOCw5LjItNy4yLDExLjJDMjguNCwzMC40LDI4LjMsMzAuNCwyOC4yLDMwLjR6Ii8+CjxwYXRoIGNsYXNzPSJzdDEiIGQ9Ik0yMy4yLDExLjNjLTAuMSwwLTAuMiwwLTAuMywwYy0wLjUtMS44LTEuNi0zLjMtMy4xLTQuNWMtMS43LTEuMy0zLjctMi01LjgtMmMtNS4xLDAtOS4zLDQuMS05LjMsOS4yCgljMCwwLDAsMC4xLDAsMC4xYy0zLjUsMS4xLTUuNCw0LjktNC4zLDguNGMwLjYsMS44LDEuOSwzLjMsMy43LDQuMXYtMS42Yy0yLjUtMS41LTMuNC00LjctMS45LTcuMmMwLjctMS4zLDItMi4yLDMuNC0yLjVsMC42LTAuMQoJbDAtMC42YzAtMC4yLDAtMC40LDAtMC42YzAtNC4zLDMuNS03LjcsNy44LTcuN2MzLjYsMCw2LjgsMi41LDcuNiw2bDAuMSwwLjZsMC42LTAuMWMwLjIsMCwwLjUsMCwwLjcsMGMzLjYsMCw2LjUsMi45LDYuNSw2LjUKCWMwLDEuOS0wLjgsMy43LTIuMiw0Ljl2MS44YzIuMy0xLjQsMy43LTMuOSwzLjctNi42QzMxLjEsMTQuOCwyNy41LDExLjMsMjMuMiwxMS4zeiIvPgo8cGF0aCBjbGFzcz0ic3QyIiBkPSJNMS4yLDEyLjJjMCwwLTAuMSwwLTAuMSwwYy0wLjQtMC4xLTAuNi0wLjQtMC42LTAuOEMxLjcsNC45LDcuNCwwLjIsMTQsMC4yYzMuMSwwLDYuMiwxLjEsOC42LDMKCWMwLjksMC43LDEuNiwxLjUsMi4zLDIuM2MwLjIsMC4zLDAuMiwwLjgtMC4xLDFjLTAuMywwLjItMC44LDAuMi0xLTAuMWMtMC42LTAuOC0xLjMtMS41LTItMi4xYy0yLjItMS44LTUtMi43LTcuOC0yLjcKCWMtNiwwLTExLjEsNC4yLTEyLjIsMTBDMS44LDEyLDEuNSwxMi4yLDEuMiwxMi4yeiBNMTguMywxOGMtMC40LDAtMC43LDAuMy0wLjgsMC43YzAsMC40LDAuMywwLjcsMC43LDAuOGMwLDAsMCwwLDAuMSwwaDMuOQoJbC04LjUsOC4xYy0wLjMsMC4zLTAuMywwLjcsMCwxYzAuMywwLjMsMC43LDAuMywxLDBsOC41LTh2My45YzAsMC40LDAuNCwwLjcsMC44LDAuN2MwLjQsMCwwLjctMC4zLDAuNy0wLjdWMThMMTguMywxOEwxOC4zLDE4egoJIE0xNC43LDIzLjFWMThIOS42Yy0wLjQsMC0wLjcsMC40LTAuNywwLjhjMCwwLjQsMC4zLDAuNywwLjcsMC43aDIuNkw3LDI0LjJjLTAuMywwLjMtMC4zLDAuNywwLDFjMC4zLDAuMywwLjcsMC4zLDEsMGw1LjItNC44djIuNwoJYzAsMC40LDAuNCwwLjcsMC44LDAuN0MxNC40LDIzLjgsMTQuNywyMy41LDE0LjcsMjMuMUwxNC43LDIzLjF6IE0xOC44LDI4LjZjMCwwLjQsMC4zLDAuNywwLjcsMC43aDIuN2wtNC43LDUuMQoJYy0wLjMsMC4zLTAuMywwLjcsMCwxYzAuMywwLjMsMC43LDAuMywxLDBjMCwwLDAsMCwwLjEtMC4xbDQuNi01VjMzYzAsMC40LDAuMywwLjcsMC43LDAuOGMwLjQsMCwwLjctMC4zLDAuOC0wLjdjMCwwLDAsMCwwLTAuMQoJdi01LjFoLTUuMUMxOS4xLDI3LjksMTguOCwyOC4yLDE4LjgsMjguNkwxOC44LDI4LjZ6Ii8+Cjwvc3ZnPgo='
	$css = $script:ReportCss
	$js = $script:ReportJs

	$sb = New-Object System.Text.StringBuilder
	[void]$sb.AppendLine('<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">')
	[void]$sb.AppendLine('<title>VMware vDefend - Configuration Migration Report</title><style>' + $css + '</style></head><body>')
	[void]$sb.AppendLine('<div class="main-container"><header><img height="36px" width="36px" src="data:image/svg+xml;base64,' + $logo + '"><span class="title">VMware vDefend Configuration Migration Report</span></header>')
	[void]$sb.AppendLine('<ul class="nav">')
	[void]$sb.AppendLine('<li class="nav-item active" onclick="showTab(''overview'', this)">Overview</li>')
	[void]$sb.AppendLine('<li class="nav-item" onclick="showTab(''results'', this)">Results</li>')
	[void]$sb.AppendLine("<li class=`"nav-item`" onclick=`"showTab('issues', this)`">Issues ($($failedItems.Count))</li>")
	[void]$sb.AppendLine("<li class=`"nav-item`" onclick=`"showTab('drift', this)`">Sync &amp; Drift ($($driftItems.Count))</li>")
	[void]$sb.AppendLine("<li class=`"nav-item`" onclick=`"showTab('duplicates', this)`">Duplicates ($($dupItems.Count))</li>")
	[void]$sb.AppendLine("<li class=`"nav-item`" onclick=`"showTab('warnings', this)`">Warnings ($cntWarnings)</li>")
	if ($selCount -gt 0) {
		[void]$sb.AppendLine("<li class=`"nav-item`" onclick=`"showTab('policyselection', this)`">Policy Selection ($selPolicyTotal)</li>")
	}
	[void]$sb.AppendLine('<li class="nav-item" onclick="showTab(''details'', this)">Run Details</li></ul>')
	[void]$sb.AppendLine('<div class="content-area">')

	# Overview
	[void]$sb.AppendLine('<div id="overview" class="tab-content active"><h2>Migration Overview</h2>' + $banner)
	if ($selCount -gt 0) {
		[void]$sb.AppendLine("<div class=`"alert alert-info`">This session included <strong>$selCount selective Security Policy migration(s)</strong> covering <strong>$selPolicyTotal</strong> selected polic(ies) and <strong>$selDepTotal</strong> dependency object(s). See the <em>Policy Selection</em> tab for the selection, the dependency tree and the outcome of each object.</div>")
	}
	[void]$sb.AppendLine('<div class="summary-grid">' + $statHtml + '</div>')
	[void]$sb.AppendLine('<div class="chart-row"><div class="summary-card chart-box"><h3>Source NSX Manager</h3>' + (ConvertTo-MetricRows $srcInfo) + '</div><div class="summary-card chart-box"><h3>Destination NSX Manager</h3>' + (ConvertTo-MetricRows $dstInfo) + '</div></div>')
	[void]$sb.AppendLine('<h3>Results by Object Type</h3>' + $overviewTypeTable)
	[void]$sb.AppendLine('<div class="chart-container"><h3>Objects in Sync at Destination</h3><div class="bar-graph">' + $barHtml.ToString() + '</div></div></div>')

	# Results
	[void]$sb.AppendLine('<div id="results" class="tab-content"><h2>Migration Results</h2><p class="assessment-description">Latest outcome for every object processed this session, grouped by type. Click a section to expand it. If an object was processed more than once, the most recent result is shown and the number of attempts is listed.</p>' + $resultsHtml.ToString() + '</div>')

	# Issues
	[void]$sb.AppendLine('<div id="issues" class="tab-content"><h2>Objects That Did Not Migrate</h2><div class="alert alert-info"><strong>Failed</strong> objects were rejected by the destination NSX Manager. <strong>Skipped</strong> objects were intentionally not copied (for example, an unsupported member type for a VPC destination).</div>' + $issuesTable + '</div>')

	# Drift
	[void]$sb.AppendLine('<div id="drift" class="tab-content"><h2>Objects Needing Sync</h2><div class="alert alert-info">The Migrator tags every object it copies with <code>Migrator-LastSync</code>. <strong>Source Modified</strong> means the source changed after the last sync. <strong>Destination Modified</strong> means someone edited the object at the destination after it was migrated. Current sync mode: <strong>' + (& $H $SyncMode) + '</strong>. The raw drift data is also written to <code>' + (& $H $DriftReportOutput) + '</code>.</div>' + $preExistingNote + $driftTable + '</div>')

	# Duplicates
	[void]$sb.AppendLine('<div id="duplicates" class="tab-content"><h2>Duplicates</h2>' + $dupNote + $dupTable + '</div>')

	# Warnings
	[void]$sb.AppendLine('<div id="warnings" class="tab-content"><h2>Warnings, Adjustments &amp; Manual Follow-up</h2><p class="assessment-description">Automatic adjustments made to satisfy destination constraints, and items that require manual action after migration.</p>' + $noteTable + '</div>')

	# Policy selection
	if ($selCount -gt 0) {
		[void]$sb.AppendLine('<div id="policyselection" class="tab-content"><h2>Selective Security Policy Migration</h2><div class="alert alert-info">Security Policies chosen from menu option 11 (Select). The Migrator resolved every Group (including nested child groups), Service (including nested services), Context Profile and Custom Attribute the policies reference and migrated them first, children before parents. A policy is <strong>Skipped</strong> if one of its dependencies failed. The full dependency list is also written to <code>' + (& $H $PolicyDependencyOutput) + '</code>.</div>' + $selHtml.ToString() + '</div>')
	}

	# Run details
	[void]$sb.AppendLine('<div id="details" class="tab-content"><h2>Run Details</h2><div class="chart-row"><div class="summary-card chart-box"><h3>Session</h3>' + (ConvertTo-MetricRows $toolInfo) + '</div></div>')
	[void]$sb.AppendLine('<h3>Script Parameters</h3><p class="assessment-description">Passwords are masked.</p>' + $paramTable)
	[void]$sb.AppendLine('<h3>Domain Mapping</h3>' + $domainTable)
	[void]$sb.AppendLine('<h3>Actions Executed</h3>' + $historyTable + '</div>')

	[void]$sb.AppendLine('</div></div><script>' + $js + '</script></body></html>')
	return $sb.ToString()
}

Function Export-MigrationReport {
	Try {
		$html = New-MigrationReportHtml
		$fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($HtmlReportOutput)
		$dir = Split-Path $fullPath -Parent
		if ($dir -and -not (Test-Path -PathType Container $dir)) {
			New-Item -ItemType Directory -Path $dir -Force | Out-Null
		}
		[System.IO.File]::WriteAllText($fullPath, $html, (New-Object System.Text.UTF8Encoding($true)))
		$msg = "HTML migration report exported to $fullPath"
		Write-Host $msg -ForegroundColor Green
		Write-Host
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] " + $msg)
	}
	Catch {
		$msg = "Unable to write the HTML migration report to '$HtmlReportOutput': $($_.Exception.Message)"
		Write-Host $msg -ForegroundColor Red
		Write-Host
		Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] [ERROR] " + $msg)
	}
}

$script:ReportCss = @'
:root { --clr-global-app-background: #fafafa; --clr-header-bg-color: #00364d; --clr-header-font-color: #fafafa; --clr-nav-active-box-shadow-color: #0072a3; }
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: var(--clr-global-app-background); color: #666666; font-size: 14px; line-height: 1.6; }
.main-container { display: flex; flex-direction: column; min-height: 100vh; }
header { background-color: var(--clr-header-bg-color); color: var(--clr-header-font-color); padding: 1rem 2rem; display: flex; align-items: center; gap: 1.5rem; }
header .title { font-size: 1.5rem; font-weight: 400; }
.nav { background: white; box-shadow: 0 -1px 0 #cccccc inset; display: flex; list-style: none; padding: 0 2rem; flex-wrap: wrap; }
.nav-item { padding: 0.8rem 1rem; cursor: pointer; border-bottom: 3px solid transparent; }
.nav-item.active { border-bottom-color: var(--clr-nav-active-box-shadow-color); color: black; }
.nav-item:hover { border-bottom-color: var(--clr-nav-active-box-shadow-color); }
.content-area { padding: 2rem; max-width: 3500px; margin: 0 auto; width: 100%; }
.tab-content { display: none; }
.tab-content.active { display: block; }
h2 { color: black; font-size: 1.8rem; margin: 2rem 0 1rem 0; font-weight: 300; }
h3 { color: black; font-size: 1.4rem; margin: 1.5rem 0 0.8rem 0; font-weight: 400; }
code { background: #f0f0f0; padding: 0.05rem 0.35rem; border-radius: 3px; font-size: 0.9em; }
.summary-card { background: white; border: 1px solid #cccccc; border-radius: 4px; padding: 1.5rem; margin: 1rem 0; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
.summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; margin: 1rem 0; }
.stat-box { background: white; border: 1px solid #e8e8e8; border-radius: 4px; padding: 1rem; text-align: center; }
.stat-value { font-size: 2rem; font-weight: 600; color: #0072a3; }
.stat-success .stat-value { color: #2e7d32; }
.stat-warning .stat-value { color: #e68900; }
.stat-danger .stat-value { color: #d32f2f; }
.stat-label { font-size: 0.9rem; color: #666666; margin-top: 0.5rem; }
.alert { padding: 1rem; border-radius: 4px; margin: 1rem 0; border-left: 4px solid; }
.alert-info { background: #e1f5fe; border-color: #0072a3; }
.alert-warning { background: #fff3e0; border-color: #ff9800; }
.alert-danger { background: #ffebee; border-color: #f44336; }
.alert-success { background: #e8f5e9; border-color: #4caf50; }
table { width: 100%; border-collapse: separate; border-spacing: 0; border: 1px solid #cccccc; border-radius: 4px; margin: 1rem 0; background: white; }
th { background: #fafafa; color: #666666; font-weight: 600; text-align: left; padding: 0.8rem; border-bottom: 1px solid #cccccc; }
td { overflow: visible; white-space: normal; padding: 0.8rem; border-bottom: 1px solid #e8e8e8; vertical-align: top; word-break: break-word; }
tr:last-child td { border-bottom: none; }
tr:hover { background-color: #f5f5f5; }
.badge { display: inline-block; padding: 0.25rem 0.6rem; border-radius: 12px; font-size: 0.85rem; font-weight: 500; white-space: nowrap; }
.badge-success { background: #4caf50; color: white; }
.badge-warning { background: #ff9800; color: white; }
.badge-danger { background: #f44336; color: white; }
.badge-info { background: #0072a3; color: white; }
.badge-neutral { background: #78909c; color: white; }
.table-container { overflow-x: auto; overflow-y: auto; max-height: 800px; margin: 1rem 0; }
.table-container table { margin: 0; }
.data-table { font-size: 0.9rem; }
.data-table th { position: sticky; top: 0; background: #fafafa; z-index: 10; }
.metric-row { display: flex; justify-content: space-between; gap: 1rem; padding: 0.5rem 0; border-bottom: 1px solid #e8e8e8; }
.metric-row:last-child { border-bottom: none; }
.metric-label { font-weight: 500; color: #666666; }
.metric-value { color: #0072a3; font-weight: 600; text-align: right; word-break: break-all; }
.search-container { margin: 1rem 0 0 0; display: flex; align-items: center; gap: 1rem; }
.search-input { padding: 0.5rem 1rem; border: 1px solid #cccccc; border-radius: 4px; font-size: 0.9rem; width: 300px; max-width: 100%; }
.search-input:focus { outline: none; border-color: #0072a3; box-shadow: 0 0 0 2px rgba(0, 114, 163, 0.1); }
.search-results { color: #666666; font-size: 0.9rem; }
.no-results { padding: 2rem; text-align: center; color: #666666; font-style: italic; background: white; border: 1px solid #e8e8e8; border-radius: 4px; }
.sortable { cursor: pointer; user-select: none; position: relative; padding-right: 1.5rem !important; }
.sortable:hover { background-color: #e8e8e8; }
.sortable::after { content: '\21C5'; position: absolute; right: 0.5rem; opacity: 0.3; }
.sortable.sort-asc::after { content: '\2191'; opacity: 1; }
.sortable.sort-desc::after { content: '\2193'; opacity: 1; }
.assessment-section { margin: 1.5rem 0; border: 1px solid #e8e8e8; border-radius: 4px; overflow: hidden; background: white; }
.assessment-header { background: #f5f5f5; padding: 1rem 1.5rem; cursor: pointer; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #e8e8e8; }
.assessment-header:hover { background: #eeeeee; }
.assessment-title { font-weight: 600; color: #333333; }
.assessment-count { background: #0072a3; color: white; padding: 0.25rem 0.6rem; border-radius: 12px; font-size: 0.85rem; margin-left: 0.5rem; }
.assessment-content { padding: 1.5rem; display: none; }
.assessment-content.active { display: block; }
.assessment-description { color: #666666; margin-bottom: 1rem; font-style: italic; }
.toggle-icon { transition: transform 0.3s; }
.toggle-icon.active { transform: rotate(180deg); }
.chart-container { background: white; border: 1px solid #cccccc; border-radius: 4px; padding: 1.5rem; margin: 1rem 0; }
.chart-row { display: flex; gap: 2rem; flex-wrap: wrap; }
.chart-box { flex: 1; min-width: 300px; }
.bar-graph { margin-top: 1rem; }
.bar-item { margin-bottom: 1rem; }
.bar-label { display: flex; justify-content: space-between; margin-bottom: 0.3rem; font-size: 0.9rem; }
.bar-label-text { font-weight: 500; color: #333333; }
.bar-label-value { color: #0072a3; font-weight: 600; }
.bar-background { background: #e8e8e8; height: 24px; border-radius: 4px; overflow: hidden; }
.bar-fill { height: 100%; background: linear-gradient(90deg, #0072a3, #00a3e0); transition: width 0.5s ease; }
'@

$script:ReportJs = @'
function showTab(tabName, el) {
	document.querySelectorAll('.tab-content').forEach(function (t) { t.classList.remove('active'); });
	document.querySelectorAll('.nav-item').forEach(function (i) { i.classList.remove('active'); });
	document.getElementById(tabName).classList.add('active');
	if (el) { el.classList.add('active'); }
}
function sortTableByColumn(tableId, columnIndex) {
	var table = document.getElementById(tableId);
	if (!table) return;
	var tbody = table.querySelector('tbody');
	var rows = Array.from(tbody.querySelectorAll('tr'));
	var header = table.querySelectorAll('th')[columnIndex];
	table.querySelectorAll('th').forEach(function (th) { th.classList.remove('sort-asc', 'sort-desc'); });
	var newDir = (table.dataset.sortCol === String(columnIndex) && table.dataset.sortDir === 'asc') ? 'desc' : 'asc';
	table.dataset.sortDir = newDir;
	table.dataset.sortCol = String(columnIndex);
	header.classList.add(newDir === 'asc' ? 'sort-asc' : 'sort-desc');
	var numeric = /^-?[\d,]+(\.\d+)?$/;
	rows.sort(function (a, b) {
		var av = a.cells[columnIndex].textContent.trim();
		var bv = b.cells[columnIndex].textContent.trim();
		if (numeric.test(av) && numeric.test(bv)) {
			var an = parseFloat(av.replace(/,/g, '')), bn = parseFloat(bv.replace(/,/g, ''));
			return newDir === 'asc' ? an - bn : bn - an;
		}
		return newDir === 'asc' ? av.localeCompare(bv) : bv.localeCompare(av);
	});
	rows.forEach(function (r) { tbody.appendChild(r); });
}
var searchTimeout;
function filterTableWithResults(input, tableId) {
	clearTimeout(searchTimeout);
	searchTimeout = setTimeout(function () {
		var table = document.getElementById(tableId);
		var resultsSpan = document.getElementById('results-' + tableId);
		if (!table) return;
		var filter = input.value.toLowerCase();
		var rows = table.querySelectorAll('tbody tr');
		var visible = 0;
		rows.forEach(function (row) {
			var match = row.textContent.toLowerCase().indexOf(filter) !== -1;
			row.style.display = match ? '' : 'none';
			if (match) visible++;
		});
		if (resultsSpan) { resultsSpan.textContent = filter ? ('Showing ' + visible + ' of ' + rows.length + ' rows') : ''; }
	}, 300);
}
function toggleAssessment(id) {
	var content = document.getElementById('content-' + id);
	var icon = document.getElementById('icon-' + id);
	if (content && icon) { content.classList.toggle('active'); icon.classList.toggle('active'); }
}
'@

# Main menu function

Function Show-Menu {
	Clear-Host
	$srcType = if ($SourceGlobal) { "Global" } else { "Local" }
	$dstType = if ($DestinationGlobal) { "Global" } else { "Local" }
	Write-Host "================ vDefend Configuration Migrator ================" -ForegroundColor Green
	Write-Host " Version: $script:ToolVersion" -ForegroundColor Cyan
	Write-Host " Source NSX: $SourceNsxManager (v$script:SourceVersion - $srcType)" -ForegroundColor Cyan
	Write-Host " Dest NSX:   $DestinationNsxManager (v$script:DestinationVersion - $dstType)" -ForegroundColor Cyan
	Write-Host "================================================================" -ForegroundColor Green

	if ($script:DestMode -eq 'vpc') {
		Write-Host ""
		Write-Host " VPC DESTINATION MODE: '$DestinationVpc'" -ForegroundColor Yellow
		Write-Host " - Groups and Security Policies are placed in the VPC." -ForegroundColor White
		Write-Host " - Services and Context Profiles remain at Project level and are shared via '$($script:ShareName)'." -ForegroundColor White
		Write-Host " - Segment-based group membership is converted to VPC subnets using the same ID; verify the matching subnets exist in the VPC." -ForegroundColor White
		Write-Host "----------------------------------------------------------------" -ForegroundColor DarkGray
	}

	Write-Host ""
	Write-Host "--- Pre-Migration ---" -ForegroundColor Yellow
	Write-Host "1:  Run Discovery" -ForegroundColor Yellow
	Write-Host "2:  Export Duplicates Report" -ForegroundColor Yellow
	Write-Host "3:  Export Static Group Members" -ForegroundColor Yellow
	Write-Host "4:  Export Effective IPs" -ForegroundColor Yellow
	Write-Host "5:  Add Effective IPs (Static, Source & Destination)" -ForegroundColor Yellow
	Write-Host "6:  Export Tag Report" -ForegroundColor Yellow

	Write-Host ""
	Write-Host "--- Migration ---" -ForegroundColor Cyan
	Write-Host "7:  Copy Groups" -ForegroundColor Cyan
	Write-Host "8:  Copy Services" -ForegroundColor Cyan
	Write-Host "9:  Copy Profile Attributes" -ForegroundColor Cyan 
	Write-Host "10: Copy Context Profiles" -ForegroundColor Cyan
	Write-Host "11: Copy Security Policies and Rules (All or Selected)" -ForegroundColor Cyan
	Write-Host "12: Copy All" -ForegroundColor Cyan

	Write-Host ""
	Write-Host "--- Post-Migration ---" -ForegroundColor Green
	Write-Host "13: Apply VM Tags" -ForegroundColor Green
	Write-Host "14: Apply Static Group Members" -ForegroundColor Green
	Write-Host "15: Cleanup Effective IPs" -ForegroundColor Green
	Write-Host "16: Enable Migrated Rules" -ForegroundColor Green
	Write-Host "17: Apply Segment Port Tags" -ForegroundColor Green
	Write-Host "18: Cleanup Migration Tags" -ForegroundColor Green

	Write-Host ""
	Write-Host "--- Rollback ---" -ForegroundColor Red
	Write-Host "19: Delete Copied Groups" -ForegroundColor Red
	Write-Host "20: Delete Copied Services" -ForegroundColor Red
	Write-Host "21: Delete Copied Context Profiles" -ForegroundColor Red
	Write-Host "22: Delete Copied Security Policies and Rules" -ForegroundColor Red
	Write-Host "23: Delete All Copied" -ForegroundColor Red

	Write-Host ""
	Write-Host "--- Other ---" -ForegroundColor Magenta
	Write-Host "24: Build NSX Domain Map" -ForegroundColor Magenta -NoNewline
	Write-Host " [$($domainmap.count) mapped]" -ForegroundColor DarkMagenta
	Write-Host "25: Set Destination Scope" -ForegroundColor Magenta -NoNewline
	Switch ($script:DestMode) {
		'vpc' { Write-Host " [$DestinationOrg/$DestinationProject/$DestinationVpc]" -ForegroundColor DarkMagenta }
		'project' { Write-Host " [$DestinationOrg/$DestinationProject]" -ForegroundColor DarkMagenta }
		default { Write-Host " [default]" -ForegroundColor DarkMagenta }
	}

	Write-Host ""
	Write-Host "Q:  Quit" -ForegroundColor White
	Write-Host "============================================================" -ForegroundColor Green
}

# Main script logic

$response = Show-EULA
If ($response -ne 0) {
	exit
}
Clear-Host

Set-DestinationPaths

Write-Host "Fetching NSX Manager versions..." -ForegroundColor Cyan
Get-NsxVersions

Do {
	Show-Menu
	$selection = Read-Host "Please make a selection"
	Write-Host
	switch ($selection) {
		'1' {
			Invoke-RunDiscovery
		}
		'2' {
			Invoke-DuplicateReport
		}
		'3' {
			Invoke-GetGrpStaticMembers 
		}
		'4' {
			Invoke-ExportEffectiveIPs
		}
		'5' {
			Invoke-AddEffectiveIPs
		}
		'6' {
			Invoke-ExportTagReport
		}
		'7' {
			Start-MigrationAction -Name 'Copy Groups'
			Invoke-CopyGroups
			Complete-MigrationAction
		}
		'8' {
			Start-MigrationAction -Name 'Copy Services'
			Invoke-CopyServices
			Complete-MigrationAction
		}
		'9' {
			Start-MigrationAction -Name 'Copy Profile Attributes'
			Invoke-CopyAttributes
			Complete-MigrationAction
		}
		'10' {
			Start-MigrationAction -Name 'Copy Context Profiles'
			Invoke-CopyContextProfiles
			Complete-MigrationAction
		}
		'11' {
			if ($SecurityPolicyNames -or $SecurityPolicyFile) {
				$copyMode = 'S'
				Write-Host "Security Policy list supplied via parameter - using selective migration." -ForegroundColor Cyan
			}
			else {
				$copyMode = "$(Read-Host 'Copy (A)ll Security Policies, or (S)elect specific policies (their dependencies are migrated automatically)? [A/S] (default A)')".Trim()
			}
			if ($copyMode -match '^[Ss]') {
				Add-Content -Path $LogFileOutput -Value $("[" + (Get-Date) + "] [PolicySelect] Selective Security Policy migration requested.")
				$policySelection = Select-SecurityPolicies
				if ($policySelection) {
					$policyDeps = Resolve-PolicyDependencies -Policies $policySelection.Policies
					if (Show-PolicyDependencyPreview -Selection $policySelection -Dependencies $policyDeps) {
						Start-MigrationAction -Name "Copy Selected Security Policies ($(@($policySelection.Policies).Count))"
						Invoke-CopySelectedSecurityPolicies -Selection $policySelection -Dependencies $policyDeps
						Complete-MigrationAction
					}
					else {
						Write-Host "Selective migration cancelled. No changes were made." -ForegroundColor Yellow
					}
				}
			}
			else {
				Start-MigrationAction -Name 'Copy Security Policies and Rules'
				Invoke-CopySecurityPolicies
				Complete-MigrationAction
			}
		}
		'12' {
			Start-MigrationAction -Name 'Copy All'
			Invoke-CopyGroups
			Invoke-CopyServices
			Invoke-CopyAttributes
			Invoke-CopyContextProfiles
			Invoke-CopySecurityPolicies
			Complete-MigrationAction
		}
		'13' {
			Invoke-ApplyVMTags
		}
		'14' {
			Invoke-AddGroupMembers
		}
		'15' {
			Invoke-RemoveEffectiveIPs
		}
		'16' {
			Start-MigrationAction -Name 'Enable Migrated Rules'
			Invoke-EnableMigratedRules
			Complete-MigrationAction
		}
		'17' {
			Invoke-ApplySegmentPortTags
		}
		'18' {
			Start-MigrationAction -Name 'Cleanup Migration Tags'
			Invoke-CleanupMigrationTags
			Complete-MigrationAction
		}
		'19' {
			Invoke-DeleteCopiedResources -ResourceType "Group"
		}
		'20' {
			Invoke-DeleteCopiedResources -ResourceType "Service"
		}
		'21' {
			Invoke-DeleteCopiedResources -ResourceType "PolicyContextProfile"
		}
		'22' {
			Invoke-DeleteCopiedResources -ResourceType "SecurityPolicy"
		}
		'23' {
			Invoke-DeleteCopiedResources -ResourceType "*"
		}
		'24' {
			Invoke-BuildDomainMap
		}
		'25' {
			Invoke-SetDestinationScope
		}
	}
	if ($selection -ne 'q') {
		pause
	}
} until ($selection -eq 'q')
