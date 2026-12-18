#Requires -Version 7.0
<#
.SYNOPSIS
	Copies a DFW Security Policy (and its rules) into a Redirection Policy that points at a
	Service Chain, all on the same NSX Manager.

.DESCRIPTION
	Primary use case: migrating from a 3rd party firewall to vDefend DFW where Service Insertion
	redirects traffic to the 3rd party firewall. Cloning the DFW Security Policy into a Redirection
	Policy with DO_NOT_REDIRECT rules lets an admin programmatically stop redirecting the traffic
	that DFW now covers, instead of rebuilding the match criteria by hand.

	For the Security Policy named in -SourcePolicy, the script:
	  * Reads the policy and its user-created rules from the NSX Manager.
	  * Finds the Service Chain named in -ServiceChain.
	  * Creates a Redirection Policy named "migrated-<SourcePolicy>-<ServiceChain>" in the same
	    domain, placed after the highest existing redirection policy sequence number.
	  * Converts every rule to a RedirectionRule with action DO_NOT_REDIRECT and disabled = true,
	    so nothing is redirected until the rules are reviewed and enabled in NSX.

	Groups and services referenced by the rules are shared objects in the same NSX Manager, so
	they are referenced as-is and do not need to be copied.

	L7 rules and context profiles are not supported in Service Insertion Redirection policies.
	Only the L4 details of each rule are copied.

	A redirection policy that already exists with the same name is skipped.
	Each policy is only created after the user confirms at the prompt.
	Activity and errors are written to the log file given in -LogFileOutput.

	Only NSX Local Managers (Policy API under /policy/api/v1/infra) are supported.

.NOTES
	Version: 2.1.0

.PARAMETER NsxManager
	FQDN or IP of the NSX Manager.
.PARAMETER Credential
	PSCredential for the NSX Manager. Prompted for (password masked) if omitted.
.PARAMETER Domain
	NSX domain ID containing the Security Policy and the new Redirection Policy. Default: default
.PARAMETER ServiceChain
	Display name of the Service Chain the new redirection policy points to.
.PARAMETER SourcePolicy
	Display name of the Security Policy to copy.
.PARAMETER LogFileOutput
	Path of the log file. Default: migrator.log
.PARAMETER StopOnError
	When $true (default) the script pauses after an API error so it can be reviewed.
.PARAMETER VerboseOutput
	Prints the method, URI and body of every PATCH/POST call.

.EXAMPLE
	.\DFW-to-Redirect-Clone.ps1 -NsxManager nsx.example.com `
		-SourcePolicy "App-Tier-Policy" -ServiceChain "Partner-Chain-1"

	You are prompted for the credentials.

.EXAMPLE
	$cred = Get-Credential
	.\DFW-to-Redirect-Clone.ps1 -NsxManager nsx.example.com -Credential $cred -Domain "my-domain" `
		-SourcePolicy "App-Tier-Policy" -ServiceChain "Partner-Chain-1"
#>
param (
	[Parameter(Mandatory)][string]$NsxManager,
	[PSCredential]$Credential,
	[string]$Domain = "default",
	[Parameter(Mandatory)][string]$ServiceChain,
	[Parameter(Mandatory)][string]$SourcePolicy,
	[string]$LogFileOutput = "migrator.log",
	[bool]$StopOnError = $true,
	[switch]$VerboseOutput
)

$ScriptVersion = "2.1.0"

# Prompt the user to accept the disclaimer. Returns 0 when the user accepts.
Function Show-EULA {

	$eula = "`nThe Software is provided 'as is' without warranty of any kind, either express or implied. Use at your own risk. `n"

	$Accept = New-Object System.Management.Automation.Host.ChoiceDescription '&Accept', 'Accept?'
	$decline = New-Object System.Management.Automation.Host.ChoiceDescription '&Decline', 'Decline?'
	$options = [System.Management.Automation.Host.ChoiceDescription[]]($Accept, $decline)
	$title = "DFW-to-Redirect v$ScriptVersion - Do you want to continue?"
	$message = $eula

	$proceed = $host.ui.PromptForChoice($title, $message, $options, 0)
	return $proceed
}

# Append a timestamped line to the log file
Function Write-Log {
	param ([string]$Message)
	Add-Content -Path $LogFileOutput -Value "[$(Get-Date)] $Message"
}

# Function to make API calls against $NsxManager. Returns the 'results' of every page for GET requests.
Function Invoke-NSXRequest {
	param (
		[string]$Method,
		[string]$Uri,
		[string]$Body,
		[switch]$RethrowOnError
	)

	$params = @{
		Method         = $Method
		Uri            = "https://$NsxManager$Uri"
		Authentication = "Basic"
		Credential     = $Credential
		ContentType    = "application/json"
	}

	if ($Body) {
		$params.Add("Body", $Body)
	}

	if ($VerboseOutput -and ($Method -eq 'PATCH' -or $Method -eq 'POST')) {
		Write-Host "API Call: $Method https://$NsxManager$Uri" -ForegroundColor Cyan
		if ($Body) {
			Write-Host "Body: $Body" -ForegroundColor Cyan
		}
	}

	Try {
		$completeResults = @()
		$results = $null
		$cursor = $null
		# Append the paging cursor with '&' if the URI already has a query string, otherwise '?'
		$separator = if ($Uri -like '*`?*') { '&' } else { '?' }

		Do {
			If ($cursor -and $Method -eq "GET") {
				$params.Uri = "https://$NsxManager$Uri$($separator)cursor=$cursor"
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
		Else {
			return @()
		}
	}
	Catch {
		Write-Host
		Write-Host -f red "Encountered Error while making a $($_.TargetObject.Method) call against URI $($_.TargetObject.RequestUri.originalstring)"
		Write-Host -f red $_.ErrorDetails.message
		Write-Host
		Write-Log "Encountered Error while making a $($_.TargetObject.Method) against URI $($_.TargetObject.RequestUri.originalstring)"
		If ($Body) { Add-Content -Path $LogFileOutput -Value ($Body + "`r`n") }
		Add-Content -Path $LogFileOutput -Value $_.Exception.Message
		Add-Content -Path $LogFileOutput -Value $_.ErrorDetails.message
		If ($RethrowOnError) {
			throw $_
		}
		If ($StopOnError) {
			Write-Host "Pausing script because the StopOnError script parameter is set to true." -ForegroundColor Yellow
			Read-Host "Press Enter to continue the script or press CTRL + C to abort"
		}
	}
}

Function Invoke-CopySecurityPolicies {

	Write-Host "Copying Security Policies and their associated Rules from DFW to Redirect..." -ForegroundColor Green
	Write-Host
	Write-Log "Copying Security Policies and their associated Rules from DFW to Redirect... (script version $ScriptVersion)"

	# Find the Service Chain(s) matching the supplied name
	$ServiceChains = @(Invoke-NSXRequest -Method 'GET' -Uri "/policy/api/v1/infra/service-chains" | Where-Object { $_.display_name -eq $ServiceChain })

	If ($ServiceChains) {
		Write-Host "Found Service Chain $($ServiceChains.display_name)" -ForegroundColor Cyan
		Write-Host
	}
	Else {
		Write-Host "No Service Chain found named '$ServiceChain'" -ForegroundColor Red
		exit 1
	}

	# Collect the Security Policy and the existing (non-default) Redirection Policies
	$SourcePolicies = @(Invoke-NSXRequest -Method 'GET' -Uri "/policy/api/v1/infra/domains/$Domain/security-policies" | Where-Object { $_.display_name -eq $SourcePolicy } | Select-Object -ExcludeProperty _revision, _last_modified_user, _last_modified_time, _create_user, _create_time, _protection, _system_owned, overridden, marked_for_delete, owner_id, realization_id, unique_id, parent_path, relative_path, remote_path, connectivity_strategy, default_rule_id, internal_sequence_number, is_default, lock_modified_by, lock_modified_time, logging_enabled, origin_site_id, rule_count, target_type, resource_type)

	$ExistingPolicies = @(Invoke-NSXRequest -Method 'GET' -Uri "/policy/api/v1/infra/domains/$Domain/redirection-policies" | Where-Object { $_.is_default -eq $false })

	If (-not $SourcePolicies) {
		Write-Host "No Security Policy found named '$SourcePolicy' in domain '$Domain'" -ForegroundColor Red
		exit 1
	}

	Write-Host "Filtered Source Policy List:" -ForegroundColor Yellow
	$SourcePolicies | Select-Object display_name, id | Format-Table | Out-Host

	Write-Host "Existing Redirection Policy List" -ForegroundColor Yellow
	$ExistingPolicies | Select-Object display_name, id | Format-Table | Out-Host

	# Collect all user-created DFW rules
	$SourceRules = Invoke-NSXRequest -Method 'GET' -Uri "/policy/api/v1/search/query?query=resource_type:Rule AND parent_path:(*security-policies*)" | Where-Object { ($_._create_user -notmatch "system") -and ($_._system_owned -notmatch "true") -and ($_.is_default -notmatch "true") } | Select-Object -ExcludeProperty _create_time, _create_user, _last_modified_time, _last_modified_user, _links, _protection, _revision, _schema, _self, _system_owned, children, is_default, marked_for_delete, origin_site_id, overridden, owner_id, realization_id, relative_path, remote_path, rule_id, unique_id, path

	# New policies are placed after the highest sequence number in the domain
	$maxSequence = [int]($ExistingPolicies.sequence_number | Measure-Object -Maximum).Maximum

	Foreach ($policy in $SourcePolicies) {

		Write-Host "Working on Policy $($policy.display_name)" -ForegroundColor Green
		Write-Log "Working on Policy $($policy.display_name)"
		Write-Host

		# Rules belonging to this policy, converted to disabled DO_NOT_REDIRECT redirection rules
		$rulesArray = @($SourceRules | Where-Object { $_.parent_path -eq $policy.path } | Select-Object -ExcludeProperty parent_path)
		Foreach ($rule in $rulesArray) {
			$rule | Add-Member -MemberType NoteProperty -Name "resource_type" -Value "RedirectionRule" -Force
			$rule | Add-Member -MemberType NoteProperty -Name "action" -Value "DO_NOT_REDIRECT" -Force
			$rule | Add-Member -MemberType NoteProperty -Name "disabled" -Value $true -Force
		}

		Foreach ($SC in $ServiceChains) {
			$MigratedName = "migrated-$($policy.display_name)-$($SC.display_name)"

			If ($ExistingPolicies.display_name -ccontains $MigratedName) {
				Write-Host "Not migrating " -NoNewline -ForegroundColor red
				Write-Host "$($policy.display_name) " -NoNewline
				Write-Host "since a redirection policy named $MigratedName already exists." -ForegroundColor red
				Write-Host
				continue
			}

			# Build the redirection policy from a copy so the source policy object is not modified
			$newSequence = $maxSequence + 10
			$newPolicy = $policy | Select-Object -Property * -ExcludeProperty path
			$newPolicy | Add-Member -MemberType NoteProperty -Name "redirect_to" -Value @($SC.path) -Force
			$newPolicy | Add-Member -MemberType NoteProperty -Name "rules" -Value $rulesArray -Force
			$newPolicy | Add-Member -MemberType NoteProperty -Name "sequence_number" -Value $newSequence -Force
			$newPolicy | Add-Member -MemberType NoteProperty -Name "display_name" -Value $MigratedName -Force
			$json = $newPolicy | ConvertTo-Json -Depth 10

			Write-Host "Working on rules in Service Chain $($SC.display_name)" -ForegroundColor Green
			Write-Log "Working on rules in Service Chain $($SC.display_name)"
			Write-Host
			$rulesArray | Select-Object display_name, disabled, resource_type | Format-Table | Out-Host
			Write-Host "The rules above will be migrated into a new redirection policy called $MigratedName with sequence $newSequence. Type Y to continue..." -ForegroundColor Yellow
			Write-Host
			$response = Read-Host "Enter your response"
			Write-Log "User response to create redirection policy called $MigratedName with the rules listed below = $response"
			Add-Content -Path $LogFileOutput -Value ($rulesArray | Select-Object display_name, resource_type | Format-Table | Out-String)
			Write-Host

			if ($response -match '^\s*y') {
				Try {
					Invoke-NSXRequest -Method 'PATCH' -Uri "/policy/api/v1/infra/domains/$Domain/redirection-policies/$MigratedName" -Body $json -RethrowOnError | Out-Null
					$maxSequence = $newSequence
					Write-Host "Successfully migrated $MigratedName" -ForegroundColor Green
					Write-Log "Successfully migrated $MigratedName"
				}
				Catch {
					Write-Host "Failed to migrate $MigratedName. See $LogFileOutput for details." -ForegroundColor Red
					Write-Log "Failed to migrate $MigratedName"
					If ($StopOnError) {
						Write-Host "Pausing script because the StopOnError script parameter is set to true." -ForegroundColor Yellow
						Read-Host "Press Enter to continue the script or press CTRL + C to abort" | Out-Null
					}
				}
				Write-Host
			}
			Else {
				$msg = "Create redirection policy operation has been cancelled."
				Write-Host $msg -ForegroundColor Yellow
				Write-Host
				Write-Log $msg
			}
		}
	}

	Write-Host "Copying Security Policies Completed..." -ForegroundColor Green
	Write-Host
	Write-Log "Copying Security Policies Completed..."
}

# Main script logic

If ((Show-EULA) -ne 0) {
	exit
}
Clear-Host

If (-not $Credential) {
	$Credential = Get-Credential -Message "Enter the NSX Manager ($NsxManager) credentials"
}

If (-not $Credential) {
	Write-Host "Credentials are required." -ForegroundColor Red
	exit 1
}

Invoke-CopySecurityPolicies
