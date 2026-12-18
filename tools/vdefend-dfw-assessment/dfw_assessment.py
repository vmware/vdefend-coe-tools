from nsx_modules import *
from tabulate import tabulate
from getpass import getpass
from datetime import datetime
from tqdm import tqdm
import pyfiglet
import os
import sys
import shutil
import pandas
import urllib3
import argparse
import time
import warnings

# Disable insecure certificate warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Print banner
print(pyfiglet.figlet_format("vDefend", width=180), end="")
print(pyfiglet.figlet_format("DFW Assessment", width=180))

# Block for Argparse and subcommands for migrate and cleanup
parser = argparse.ArgumentParser(description="vDefend DFW Assessment", add_help=True)
parser.add_argument("-v", "--version", action="version",
                    version="vDefend DFW Assessment v1.2.0")
subparsers = parser.add_subparsers(
    title='Valid Subcommands', help="Available Subcommands")
parser_group_export = subparsers.add_parser(
    "export_dfw", help='Export DFW configuration (export -h for help)')
parser_group_export.add_argument("-u", "--username", action="store", type=str, metavar="USERNAME",
                                 dest="username", required=True, help="User with Enterprise admin privileges to NSX")
parser_group_export.add_argument("-p", "--password", action="store", type=str,
                                 metavar="PASSWORD", dest="password", required=False, help="User Password")
parser_group_export.add_argument("-i", "--nsx_manager_ip", action="store", type=str,
                                 metavar="NSX_MANAGER_IP/FQDN", dest="nsx_manager_ip", required=True, help="NSX Manager IP or FQDN")
parser_group_export.add_argument("-m", "--mode", action="store", type=str, metavar="LM or GM",
                                 dest="mode", required=True, help="Provide LM (if local manager) or GM (if global manager)")
parser_group_export.set_defaults(which="export_dfw")
parser_rulestats_export = subparsers.add_parser(
    "get_rulestats", help='Export Rule stats from ESXi hosts (export -h for help)')
parser_rulestats_export.add_argument("-u", "--username", action="store", type=str, metavar="USERNAME",
                                     dest="username", required=True, help="User with Enterprise admin privileges to NSX")
parser_rulestats_export.add_argument("-p", "--password", action="store", type=str,
                                     metavar="PASSWORD", dest="password", required=False, help="User Password")
parser_rulestats_export.add_argument("-i", "--nsx_manager_ip", action="store", type=str,
                                     metavar="NSX_MANAGER_IP/FQDN", dest="nsx_manager_ip", required=True, help="NSX Manager IP or FQDN")
parser_rulestats_export.add_argument("--auto-accept-host-keys", action="store_true",
                                     dest="auto_accept_host_keys", default=False,
                                     help="Automatically accept unknown SSH host keys of ESXi hosts. INSECURE (susceptible to man-in-the-middle attacks); "
                                          "only use on trusted networks. By default only hosts already in known_hosts are trusted")
parser_rulestats_export.set_defaults(which="get_rulestats")
parser_assess_export = subparsers.add_parser(
    "assess_dfw", help='Assess Exported DFW configuration (export -h for help)')
parser_assess_export.add_argument("--no-html", action="store_false", dest="html",
                                  help="Skip HTML report generation")
parser_assess_export.set_defaults(which="assess_dfw")
# Creates a Namespace Object. The parameters are attributes of this object
args = parser.parse_args()

# Checking if subcommands are called with the main script
if not hasattr(args, "which"):
    print(tabulate([["No Operation requested", "Select from one of the subcommands below:"]], headers=[
          "Error", "Description"], showindex=True, tablefmt="fancy_grid"))
    parser.parse_args(["-h"])

# Export DFW of LM
if getattr(args, "which") == "export_dfw" and getattr(args, "mode") == "LM":

    # Banner
    print(
        '\033[92m' + f"TASK 1/2: Export vDefend DFW (NSX Local Manager at {getattr(args, 'nsx_manager_ip')})" + '\033[0m' + "\n")
    start_time = datetime.now().strftime('%H:%M:%S')
    print('\033[33m' + f"Task Start: {start_time}" + '\033[0m' + "\n")

    URL = f"https://{getattr(args, 'nsx_manager_ip')}"
    headers = {
        "Content-Type":   "application/x-www-form-urlencoded"
    }
    LOGIN = {
        "j_username":   getattr(args, "username"),
        "j_password":   getattr(args, "password") if getattr(args, "password") else getpass(prompt=f"\nEnter Password for {getattr(args, 'username')}: ")
    }

    # Login to source NSX and fetch X-XSRFToken
    login = NsxLogin(URL, headers, LOGIN)
    login.create_session()

    headers.update({
        "X-XSRF-TOKEN": login.xsrftoken
    })
    session_cookie = login.cookie
    # Content Type application/json required for subsequent operations
    headers["Content-Type"] = "application/json"

    # Create Artifacts directory
    for each_item in tqdm(range(1), desc="Creating Export dir....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
        time.sleep(2)
        if os.path.exists(f"./Artifacts_{getattr(args, 'nsx_manager_ip')}"):
            shutil.rmtree(f"./Artifacts_{getattr(args, 'nsx_manager_ip')}")
        os.makedirs(f"./Artifacts_{getattr(args, 'nsx_manager_ip')}")
        # Create csv for skipped settings capture
        dict_skipped_csv_headers = {
            "Object": [],
            "Name": [],
            "ID": [],
            "Setting": [],
            "Json_body": []
        }
        df_skipped_csv_headers = pandas.DataFrame(dict_skipped_csv_headers)
        df_skipped_csv_headers.to_csv(
            f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_skipped_objects_{getattr(args, 'nsx_manager_ip')}.csv", header=True, index=False)

    # Initialize General Settings
    nsx_dfw_general = NsxDfwGeneral(URL, headers, session_cookie)
    nsx_dfw_general.get_nsx_version()  # Get NSX version info
    nsx_dfw_general.get_nsx_form_factor()  # Get NSX form factor
    nsx_dfw_general.get_cluster_info()
    nsx_dfw_general.get_federation_info()
    nsx_dfw_general.export_general()

    # Initialize Domains
    nsx_domain = NsxDomain(URL, headers, session_cookie)
    nsx_domain.get_domains()

    # Initialize Security Groups
    nsx_security_group = NsxSecurityGroup(URL, headers, session_cookie)
    nsx_security_group.compare_nsx_version(nsx_dfw_general.nsx_version)
    nsx_security_group.get_security_groups()
    nsx_security_group.get_global_security_groups(
        nsx_domain.dict_domain_id_name)
    nsx_security_group.export_security_groups()
    nsx_security_group.export_globalgroup_xref()

    # Initialize Services
    nsx_service = NsxService(URL, headers, session_cookie)
    nsx_service.get_services()
    nsx_service.get_global_services()
    nsx_service.export_services()

    # Initialize Tags
    nsx_tag = NsxTag(URL, headers, session_cookie)
    nsx_tag.get_tags()
    nsx_tag.export_tags()

    # Initialize Security Policies
    nsx_security_policy = NsxSecurityPolicy(URL, headers, session_cookie)
    nsx_security_policy.export_security_policies(nsx_security_group.dict_groups_path_name, nsx_security_group.dict_gm_groups_path_name, nsx_service.dict_services_path_name, nsx_service.dict_servicepath_alg,
                                                 nsx_service.dict_global_services_path_name, nsx_service.dict_global_service_alg, nsx_security_group.list_groups_path_ip_based, nsx_security_group.list_global_groups_path_ip_based)
    nsx_security_policy.export_policy_schedulers()

    # Initialize Host Transport Nodes
    nsx_host_transport_node = NsxHostTransportNode(
        URL, headers, session_cookie)
    nsx_host_transport_node.export_hosttransportnodes()

    # Initialize Inventory Objects
    nsx_virtual_machine = NsxVirtualMachine(URL, headers, session_cookie)
    nsx_virtual_machine.export_virtual_machines(
        nsx_host_transport_node.dict_esxi_vspherecluster_vcenter)

    # Export other General Settings
    nsx_dfw_general.export_exclude_list(
        nsx_security_group.dict_groups_path_name, nsx_security_group.dict_gm_groups_path_name)
    nsx_dfw_general.export_ip_reputation()
    nsx_dfw_general.export_gm2lm_sync_state()
    nsx_dfw_general.export_nsx_compliance()
    nsx_dfw_general.export_capacity_usage()

    # Logout session
    login.destroy_session()

    # Print End Time
    end_time = datetime.now().strftime('%H:%M:%S')
    print('\033[33m' + f"Task End: {end_time}" + '\033[0m' + "\n")

    # Compute total API calls made
    total_api_calls = sum([NsxLogin.api_counter, NsxDfwGeneral.api_counter, NsxDomain.api_counter, NsxSecurityGroup.api_counter,
                          NsxHostTransportNode.api_counter, NsxSecurityPolicy.api_counter, NsxService.api_counter, NsxTag.api_counter, NsxVirtualMachine.api_counter])
    try:
        time_difference = datetime.strptime(
            end_time, '%H:%M:%S') - datetime.strptime(start_time, '%H:%M:%S')
        print("Total API Calls: " + '\033[33m' + f"{total_api_calls}" +
              f" (Approx {total_api_calls // time_difference.total_seconds()} api/sec)" + '\033[0m' + "\n")
    except:
        print("Total API Calls: " + '\033[33m' +
              f"{total_api_calls}" + '\033[0m' + "\n")

    # Generate xlsx
    df_groups = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_groups_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_inv_vms = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_Inventory_VMs_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_policies = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_policies_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_policy_schedulers = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_policy_schedulers_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_transport_nodes = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_Transport_Hosts_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_capacity_usage = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_Capacity_Usage_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_tags = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_Tags_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_exclude_list = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_ExcludeList_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_ip_reputation = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_IP_Reputation_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_general = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_General_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_skipped = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_skipped_objects_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_services = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_services_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_globalgroups_xref = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_global_groups_Xref_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_gm2lm_sync = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_GM2LM_Sync_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_compliance = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_compliance_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)

    # Add summary information to General tab
    summary_data = {
        "Item": [
            "--- SUMMARY ---",
            "Total Security Groups",
            "Total Security Policies",
            "Total DFW Rules",
            "Total Services",
            "Total Tags",
            "Total VMs in Inventory",
            "Total Transport Hosts",
            "--- TAB DESCRIPTIONS ---",
            "General Tab",
            "Security Policies Tab",
            "Policy Schedulers Tab",
            "Security Groups Tab",
            "Security Global Groups Cross Ref Tab",
            "Security Services Tab",
            "Inventory VMs Tab",
            "Tags Tab",
            "Exclude List Tab",
            "IP Reputation Tab",
            "Transport Hosts Tab",
            "GM_LM_Sync Tab",
            "Capacity Usage Tab",
            "Non-Compliance Report Tab",
            "Skipped_Objects Tab"
        ],
        "Value": [
            "",
            str(len(df_groups)),
            str(df_policies['Policy'].nunique()
                ) if 'Policy' in df_policies.columns else "0",
            str(len(df_policies)),
            str(len(df_services)),
            str(len(df_tags)),
            str(len(df_inv_vms)),
            str(len(df_transport_nodes)),
            "",
            "NSX Manager information, version, form factor, and cluster details",
            "All DFW security policies and rules with hit counts and statistics",
            "Scheduled policies with start/end dates and recurrence settings",
            "All security groups with membership details and where-used information",
            "Cross-reference of global groups used in local DFW rules",
            "All services and service groups with port/protocol definitions",
            "Complete VM inventory with tags, groups, and network information",
            "All security tags defined in the environment",
            "VMs and groups excluded from DFW processing",
            "IP reputation feed configuration and sync status",
            "ESXi hosts with NSX transport node information",
            "Federation synchronization status between GM and LM",
            "NSX capacity usage metrics and thresholds",
            "Non-compliant configurations and compliance violations",
            "Objects that could not be exported due to API errors"
        ]
    }
    df_summary = pandas.DataFrame(summary_data)
    df_general_with_summary = pandas.concat(
        [df_general, df_summary], ignore_index=True)

    # Suppress Openpyxl warning for excel length limit
    warnings.filterwarnings('ignore', category=UserWarning, module='openpyxl')

    try:
        with pandas.ExcelWriter(f"./DFW_Assessment_Extract_LM_{getattr(args, 'nsx_manager_ip')}.xlsx", engine='openpyxl') as writer:
            df_general_with_summary.to_excel(
                writer, sheet_name="General", index=False)
            df_policies.to_excel(
                writer, sheet_name="Security Policies", index=False)
            df_policy_schedulers.to_excel(
                writer, sheet_name="Policy Schedulers", index=False)
            df_groups.to_excel(
                writer, sheet_name="Security Groups", index=False)
            df_globalgroups_xref.to_excel(
                writer, sheet_name="Sec Global Groups Cross Ref", index=False)
            df_services.to_excel(
                writer, sheet_name="Security Services", index=False)
            df_inv_vms.to_excel(
                writer, sheet_name="Inventory VMs", index=False)
            df_tags.to_excel(writer, sheet_name="Tags", index=False)
            df_exclude_list.to_excel(
                writer, sheet_name="Exclude List", index=False)
            df_ip_reputation.to_excel(
                writer, sheet_name="IP Reputation", index=False)
            df_transport_nodes.to_excel(
                writer, sheet_name="Transport Hosts", index=False)
            df_gm2lm_sync.to_excel(
                writer, sheet_name="GM_LM_Sync", index=False)
            df_capacity_usage.to_excel(
                writer, sheet_name="Capacity Usage", index=False)
            df_compliance.to_excel(
                writer, sheet_name="Non-Compliance Report", index=False)
            df_skipped.to_excel(
                writer, sheet_name="Skipped_Objects", index=False)

            # Auto-size columns for all sheets
            for sheet_name in writer.sheets:
                worksheet = writer.sheets[sheet_name]
                for column in worksheet.columns:
                    max_length = 0
                    column_letter = column[0].column_letter
                    for cell in column:
                        try:
                            if cell.value:
                                cell_length = len(str(cell.value))
                                if cell_length > max_length:
                                    max_length = cell_length
                        except:
                            pass
                    # Cap at 100 characters
                    adjusted_width = min(max_length + 2, 100)
                    worksheet.column_dimensions[column_letter].width = adjusted_width

        print(
            '\033[92m' + f"SUCCESS: The extract is saved to ./DFW_Assessment_Extract_LM_{getattr(args, 'nsx_manager_ip')}.xlsx" + '\033[0m' + "\n")
    except Exception as e:
        print(
            '\033[91m' + f"FAILURE: Export Spreadsheet failed. Error: {str(e)}. Please check \"./Artifacts_{getattr(args, 'nsx_manager_ip')}\" directory for the csv files " + '\033[0m' + "\n")

    # Display for Next-steps
    print('\033[33m' + "NEXT STEPS:" + '\033[0m')
    print("      " + '\033[33m' +
          f"1. Review the file ./input_ssh_spec_{getattr(args, 'nsx_manager_ip')}.csv and fill the fields named CUSTOMER_INPUT" + '\033[0m')
    print("      " + '\033[33m' +
          f"2. Run the tool in get_rulestats mode -> python3 ./dfw_assessment.py get_rulestats -i {getattr(args, 'nsx_manager_ip')} -u {getattr(args, 'username')}" + '\033[0m' + '\n')

# Export DFW of GM
if getattr(args, "which") == "export_dfw" and getattr(args, "mode") == "GM":

    # Display Banner
    print(
        '\033[92m' + f"TASK 1/1: Export vDefend DFW (NSX Global Manager at {getattr(args, 'nsx_manager_ip')})" + '\033[0m' + "\n")
    start_time = datetime.now().strftime('%H:%M:%S')
    print('\033[33m' + f"Start: {start_time}" + '\033[0m' + "\n")

    URL = f"https://{getattr(args, 'nsx_manager_ip')}"
    headers = {
        "Content-Type":   "application/x-www-form-urlencoded"
    }
    LOGIN = {
        "j_username":   getattr(args, "username"),
        "j_password":   getattr(args, "password") if getattr(args, "password") else getpass(prompt=f"\nEnter Password for {getattr(args, 'username')}: ")
    }

    # Login to source NSX and fetch X-XSRFToken
    login = NsxLogin(URL, headers, LOGIN)
    login.create_session()

    headers.update({
        "X-XSRF-TOKEN": login.xsrftoken
    })
    session_cookie = login.cookie
    # Content Type application/json required for subsequent operations
    headers["Content-Type"] = "application/json"

    # Create Artifacts directory
    for each_item in tqdm(range(1), desc="Creating Export dir....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
        time.sleep(2)
        if os.path.exists(f"./Artifacts_{getattr(args, 'nsx_manager_ip')}"):
            shutil.rmtree(f"./Artifacts_{getattr(args, 'nsx_manager_ip')}")
        os.makedirs(f"./Artifacts_{getattr(args, 'nsx_manager_ip')}")
        # Create csv for skipped settings capture
        dict_skipped_csv_headers = {
            "Object": [],
            "Name": [],
            "ID": [],
            "Setting": [],
            "Json_body": []
        }
        df_skipped_csv_headers = pandas.DataFrame(dict_skipped_csv_headers)
        df_skipped_csv_headers.to_csv(
            f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_skipped_objects_{getattr(args, 'nsx_manager_ip')}.csv", header=True, index=False)

    # Export General attributes
    gm_nsx_general = GmNsxGeneral(URL, headers, session_cookie)
    gm_nsx_general.get_nsx_version()  # Get NSX version info
    gm_nsx_general.get_nsx_form_factor()  # Get NSX form factor
    gm_nsx_general.get_cluster_info()
    gm_nsx_general.get_federation_info()
    gm_nsx_general.export_general()

    # Initialize GM Domain
    gm_nsx_domain = GmNsxDomain(URL, headers, session_cookie)
    gm_nsx_domain.get_global_sites()
    gm_nsx_domain.get_global_domains()
    gm_nsx_domain.export_global_sites()
    gm_nsx_domain.export_global_domains()

    # Initialize GM Groups
    gm_nsx_group = GmNsxSecurityGroup(
        URL, headers, session_cookie, gm_nsx_domain.dict_domainsid_enforcement_points)
    gm_nsx_group.get_security_groups()
    gm_nsx_group.compare_nsx_version(gm_nsx_general.nsx_version)
    gm_nsx_group.export_security_groups()

    # Initialize Global Services
    gm_nsx_service = GmNsxService(URL, headers, session_cookie)
    gm_nsx_service.get_global_services()
    gm_nsx_service.export_services()

    # Initialize GM Security Policies
    gm_nsx_security_policy = GmNsxSecurityPolicy(
        URL, headers, session_cookie, gm_nsx_domain.dict_domainsid_enforcement_points)
    gm_nsx_security_policy.export_global_security_policies(
        gm_nsx_group.dict_gm_groups_path_name, gm_nsx_service.dict_globalservices_path_name, gm_nsx_service.dict_servicepath_alg, gm_nsx_group.list_global_groups_path_ip_based)
    gm_nsx_security_policy.export_global_policy_schedulers()

    # Initialize Tag object
    gm_nsx_tag = GmNsxTag(URL, headers, session_cookie)
    gm_nsx_tag.get_gm_tags()
    gm_nsx_tag.export_gm_tags()

    # Export other general objects
    gm_nsx_general.export_global_exclude_list(
        gm_nsx_group.dict_gm_groups_path_name)
    gm_nsx_general.export_gm2lm_sync_state()

    # Logout session
    login.destroy_session()

    # Print End Time
    end_time = datetime.now().strftime('%H:%M:%S')
    print('\033[33m' + f"End: {end_time}" + '\033[0m' + "\n")

    # Compute total API calls made
    total_api_calls = sum([NsxLogin.api_counter, GmNsxTag.api_counter, GmNsxDomain.api_counter, GmNsxService.api_counter,
                          GmNsxSecurityPolicy.api_counter, GmNsxSecurityGroup.api_counter, GmNsxGeneral.api_counter])
    try:
        time_difference = datetime.strptime(
            end_time, '%H:%M:%S') - datetime.strptime(start_time, '%H:%M:%S')
        print("Total API Calls: " + '\033[33m' + f"{total_api_calls}" +
              f" (Approx {total_api_calls // time_difference.total_seconds()} api/sec)" + '\033[0m' + "\n")
    except:
        print("Total API Calls: " + '\033[33m' +
              f"{total_api_calls}" + '\033[0m' + "\n")

    # Generate xlsx
    df_gm_nsx_site = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_Sites_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_gm_nsx_domain = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_Domains_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_gm_groups = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_groups_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_gm_policy_schedulers = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_policy_schedulers_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_gm_policies = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_policies_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_gm_exclude_list = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_ExcludeList_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_general = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_General_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_skipped = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_skipped_objects_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_services = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_services_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_gm2lm_sync = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_GM2LM_Sync_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_gm_tags = pandas.read_csv(
        f"./Artifacts_{getattr(args, 'nsx_manager_ip')}/vDefend_Tags_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)

    # Add summary information to General tab for GM
    summary_data_gm = {
        "Item": [
            "--- SUMMARY ---",
            "Total Global Groups",
            "Total Global Policies",
            "Total Global Rules",
            "Total Services",
            "Total Global Tags",
            "Total Federation Sites",
            "Total Federation Domains",
            "--- TAB DESCRIPTIONS ---",
            "General Tab",
            "Federation Sites Tab",
            "Federation Domains Tab",
            "Global Groups Tab",
            "Security Services Tab",
            "Global Policies Tab",
            "Global Policy Schedulers Tab",
            "Global Tags Tab",
            "Global Exclude List Tab",
            "GM_LM_Sync Tab",
            "Skipped_Objects Tab"
        ],
        "Value": [
            "",
            str(len(df_gm_groups)),
            str(df_gm_policies['Policy'].nunique()
                ) if 'Policy' in df_gm_policies.columns else "0",
            str(len(df_gm_policies)),
            str(len(df_services)),
            str(len(df_gm_tags)),
            str(len(df_gm_nsx_site)),
            str(len(df_gm_nsx_domain)),
            "",
            "NSX Global Manager information, version, and cluster details",
            "Federation sites configured in the Global Manager",
            "Federation domains and enforcement points",
            "Global security groups spanning multiple sites",
            "Global services available across all sites",
            "Global DFW policies and rules",
            "Scheduled global policies with recurrence settings",
            "Global tags for cross-site object tagging",
            "Global exclusion list for DFW",
            "Synchronization status between GM and LMs",
            "Objects that could not be exported due to API errors"
        ]
    }
    df_summary_gm = pandas.DataFrame(summary_data_gm)
    df_general_with_summary_gm = pandas.concat(
        [df_general, df_summary_gm], ignore_index=True)

    # Suppress Openpyxl warning for excel length limit
    warnings.filterwarnings('ignore', category=UserWarning, module='openpyxl')

    try:
        with pandas.ExcelWriter(f"./DFW_Assessment_Extract_GM_{getattr(args, 'nsx_manager_ip')}.xlsx", engine='openpyxl') as writer:
            df_general_with_summary_gm.to_excel(
                writer, sheet_name="General", index=False)
            df_gm_nsx_site.to_excel(
                writer, sheet_name="Federation Sites", index=False)
            df_gm_nsx_domain.to_excel(
                writer, sheet_name="Federation Domains", index=False)
            df_gm_groups.to_excel(
                writer, sheet_name="Global Groups", index=False)
            df_services.to_excel(
                writer, sheet_name="Security Services", index=False)
            df_gm_policies.to_excel(
                writer, sheet_name="Global Policies", index=False)
            df_gm_policy_schedulers.to_excel(
                writer, sheet_name="Global Policy Schedulers", index=False)
            df_gm_tags.to_excel(writer, sheet_name="Global Tags", index=False)
            df_gm_exclude_list.to_excel(
                writer, sheet_name="Global Exclude List", index=False)
            df_gm2lm_sync.to_excel(
                writer, sheet_name="GM_LM_Sync", index=False)
            df_skipped.to_excel(
                writer, sheet_name="Skipped_Objects", index=False)

            # Auto-size columns for all sheets
            for sheet_name in writer.sheets:
                worksheet = writer.sheets[sheet_name]
                for column in worksheet.columns:
                    max_length = 0
                    column_letter = column[0].column_letter
                    for cell in column:
                        try:
                            if cell.value:
                                cell_length = len(str(cell.value))
                                if cell_length > max_length:
                                    max_length = cell_length
                        except:
                            pass
                    # Cap at 100 characters
                    adjusted_width = min(max_length + 2, 100)
                    worksheet.column_dimensions[column_letter].width = adjusted_width

        print(
            '\033[92m' + f"SUCCESS: The extract is saved to ./DFW_Assessment_Extract_GM_{getattr(args, 'nsx_manager_ip')}.xlsx" + '\033[0m' + "\n")
    except Exception as e:
        print(
            '\033[91m' + f"FAILURE: Export Spreadsheet failed. Error: {str(e)}. Please check \"./Artifacts_{getattr(args, 'nsx_manager_ip')}\" directory for the csv files " + '\033[0m' + "\n")

# Export Rule Stats Section
if getattr(args, "which") == "get_rulestats":
    # Display Banner
    print('\033[92m' + f"TASK 2/2: Export vDefend VM & Host rules from ESXi DataPlane" + '\033[0m' + "\n")
    print(
        '\033[33m' + f"Start: {datetime.now().strftime('%H:%M:%S')}" + '\033[0m' + "\n")

    # Login
    URL = f"https://{getattr(args, 'nsx_manager_ip')}"
    headers = {
        "Content-Type":   "application/x-www-form-urlencoded"
    }
    LOGIN = {
        "j_username":   getattr(args, "username"),
        "j_password":   getattr(args, "password") if getattr(args, "password") else getpass(prompt=f"\nEnter Password for {getattr(args, 'username')}: ")
    }

    # Login to source NSX and fetch X-XSRFToken
    login = NsxLogin(URL, headers, LOGIN)
    login.create_session()

    headers.update({
        "X-XSRF-TOKEN": login.xsrftoken
    })
    session_cookie = login.cookie
    # Content Type application/json required for subsequent operations
    headers["Content-Type"] = "application/json"

    # Create Artifacts directory
    if os.path.exists(f"./Artifacts_rulestats_{getattr(args, 'nsx_manager_ip')}"):
        shutil.rmtree(
            f"./Artifacts_rulestats_{getattr(args, 'nsx_manager_ip')}")
    os.makedirs(f"./Artifacts_rulestats_{getattr(args, 'nsx_manager_ip')}")
    # Initialize Rulestats object
    rule_stats = RuleStats(URL, headers, session_cookie,
                           auto_accept_host_keys=getattr(args, "auto_accept_host_keys", False))
    rule_stats.test_ssh()
    rule_stats.get_vm_rule_stats()
    rule_stats.get_esxi_rule_stats()

    # Logout session
    login.destroy_session()

    # Print End Time
    print(
        '\033[33m' + f"End: {datetime.now().strftime('%H:%M:%S')}" + '\033[0m' + "\n")

    # Generate xlsx
    df_vm_rulestats = pandas.read_csv(
        f"./Artifacts_rulestats_{getattr(args, 'nsx_manager_ip')}/vDefend_VM_Rule_Count_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)
    df_esxi_rulestats = pandas.read_csv(
        f"./Artifacts_rulestats_{getattr(args, 'nsx_manager_ip')}/vDefend_ESXi_Rule_Count_{getattr(args, 'nsx_manager_ip')}.csv", na_filter=False)

    # Suppress Openpyxl warning for excel length limit
    warnings.filterwarnings('ignore', category=UserWarning, module='openpyxl')

    if os.path.isfile(f"./DFW_Assessment_Extract_LM_{getattr(args, 'nsx_manager_ip')}.xlsx"):
        try:
            with pandas.ExcelWriter(f"./DFW_Assessment_Extract_LM_{getattr(args, 'nsx_manager_ip')}.xlsx", engine='openpyxl', mode='a', if_sheet_exists='replace') as writer:
                df_vm_rulestats.to_excel(
                    writer, sheet_name="VM Rule Stats", index=False)
                df_esxi_rulestats.to_excel(
                    writer, sheet_name="ESXi Rule Stats", index=False)

                # Auto-size columns for rule stats sheets
                for sheet_name in ["VM Rule Stats", "ESXi Rule Stats"]:
                    if sheet_name in writer.sheets:
                        worksheet = writer.sheets[sheet_name]
                        for column in worksheet.columns:
                            max_length = 0
                            column_letter = column[0].column_letter
                            for cell in column:
                                try:
                                    if cell.value:
                                        cell_length = len(str(cell.value))
                                        if cell_length > max_length:
                                            max_length = cell_length
                                except:
                                    pass
                            adjusted_width = min(max_length + 2, 100)
                            worksheet.column_dimensions[column_letter].width = adjusted_width

            print(
                '\033[92m' + f"SUCCESS: The extract is appended to ./DFW_Assessment_Extract_LM_{getattr(args, 'nsx_manager_ip')}.xlsx" + '\033[0m' + "\n")
        except Exception as e:
            print(
                '\033[91m' + f"FAILURE: Export Spreadsheet failed. Error: {str(e)}. Please check \"./Artifacts_rulestats_{getattr(args, 'nsx_manager_ip')}\" directory for the csv files " + '\033[0m' + "\n")
    else:
        try:
            with pandas.ExcelWriter(f"./DFW_RuleStats_Extract_{getattr(args, 'nsx_manager_ip')}.xlsx", engine='openpyxl') as writer:
                df_vm_rulestats.to_excel(
                    writer, sheet_name="VM Rule Stats", index=False)
                df_esxi_rulestats.to_excel(
                    writer, sheet_name="ESXi Rule Stats", index=False)

                # Auto-size columns
                for sheet_name in writer.sheets:
                    worksheet = writer.sheets[sheet_name]
                    for column in worksheet.columns:
                        max_length = 0
                        column_letter = column[0].column_letter
                        for cell in column:
                            try:
                                if cell.value:
                                    cell_length = len(str(cell.value))
                                    if cell_length > max_length:
                                        max_length = cell_length
                            except:
                                pass
                        adjusted_width = min(max_length + 2, 100)
                        worksheet.column_dimensions[column_letter].width = adjusted_width

            print(
                '\033[92m' + f"SUCCESS: The extract is saved to ./DFW_RuleStats_Extract_{getattr(args, 'nsx_manager_ip')}.xlsx" + '\033[0m' + "\n")
        except Exception as e:
            print(
                '\033[91m' + f"FAILURE: Export Spreadsheet failed. Error: {str(e)}. Please check \"./Artifacts_rulestats_{getattr(args, 'nsx_manager_ip')}\" directory for the csv files " + '\033[0m' + "\n")

# Assess DFW Section
if getattr(args, "which") == "assess_dfw":
    print(pyfiglet.figlet_format("Assess  DFW", width=180))
    # Create Artifacts directory
    if os.path.exists(f"./Artifacts_Assessment"):
        try:
            shutil.rmtree(f"./Artifacts_Assessment")
        except:
            pass  # Directory might be in use, will overwrite files instead
    os.makedirs(f"./Artifacts_Assessment", exist_ok=True)
    print('\033[93m' + "Enter Assessment Spreadsheet Name (./DFW_Assessment_Extract_<TEXT>.xlsx:)" + '\033[0m')
    print('\033[93m' + "Note: Make sure the spreadsheet is in the current working directory\n" + '\033[0m')
    input_file = input("Spreadsheet Name: ")
    if not os.path.isfile(input_file):
        print(tabulate([["FileNotFound", "Specified File not found "]], headers=[
              "Module Name", "Error"], showindex=True, tablefmt="fancy_grid"))
        sys.exit(1)
    print()

    # Determine if this is LM or GM based on sheet names
    try:
        test_df = pandas.read_excel(input_file, sheet_name=None)
        is_gm = "Global Policies" in test_df
        is_lm = "Security Policies" in test_df
    except:
        is_lm = True
        is_gm = False

    dfw_assessment = NsxAssessment(input_file)

    # Run common assessments
    dfw_assessment.assess_security_groups()

    # Run LM-specific assessments
    if is_lm:
        print('\033[96m' + "Running Local Manager assessments..." + '\033[0m')
        dfw_assessment.assess_inventory_vms()
      # dfw_assessment.assess_tags()
      # dfw_assessment.assess_infrastructure()
        dfw_assessment.assess_security_policies()

    # Run GM-specific assessments
    if is_gm:
        print('\033[96m' + "Running Global Manager assessments..." + '\033[0m')
      # dfw_assessment.assess_global_manager_policies()
      # dfw_assessment.assess_global_manager_services()

    # Read all CSV files for export to Excel
    assessment_files = {}

    # Common assessments
    common_assessments = [
        ("AS01-Groups_IPbased", "AS01-vDefend_groups_IPbased.csv"),
        ("AS02-Groups_Empty", "AS02-vDefend_groups_empty.csv"),
        ("AS03-Groups_NonTagBased", "AS03-vDefend_groups_non-tag-based.csv"),
        ("AS04-Groups_Nested", "AS04-vDefend_groups_nested.csv"),
        ("AS05-Groups_NotUsed", "AS05-vDefend_groups_notusedin_DFW_GFW.csv"),
        ("AS06-Groups_Similar", "AS06-vDefend_groups_similar_effective_members.csv"),
        ("AS07-Groups_StaticOnly", "AS07-vDefend_groups_only_static_membership.csv"),
        ("AS12-Groups_IP-to-VM_Mapping", "AS12-vDefend_groups_vm_mapping.csv"),
        ("AS101-Groups_Conversion", "AS101-vDefend_groups_conversion_candidates.csv"),
    ]

    # LM-specific assessments
    lm_assessments = [
        ("AS08-VMs_NoMembership", "AS08-vDefend_VMs_without_membership.csv"),
        ("AS09-VMs_NoTags", "AS09-vDefend_VMs_without_tags.csv"),
        ("AS102-VMs_ExcessiveTags", "AS102-vDefend_VMs_excessive_tags.csv"),
        ("AS103-VMs_UnknownIP", "AS103-vDefend_VMs_unknown_IP.csv"),
        ("AS104-Tags_MultiTypes", "AS104-vDefend_tags_multiple_types.csv"),
        ("AS105-Tags_Top20", "AS105-vDefend_tags_top20.csv"),
        ("AS106-Hosts_NSX_Disabled", "AS106-vDefend_hosts_NSX_disabled.csv"),
        ("AS107-Hosts_ConnFail", "AS107-vDefend_hosts_connectivity_fail.csv"),
        ("AS108-Hosts_Maintenance", "AS108-vDefend_hosts_maintenance_mode.csv"),
        ("AS109-IP_Reputation", "AS109-vDefend_IP_reputation_status.csv"),
        ("AS110-Capacity_Limit", "AS110-vDefend_capacity_nearing_limit.csv"),
        ("AS111-NonCompliance", "AS111-vDefend_non_compliance_summary.csv"),
        ("AS10-Rules_ZeroHits", "AS10-vDefend_Rules_with_Zero_Hits.csv"),
        ("AS11-Policies_Stateless", "AS11-vDefend_Policies_Stateless.csv"),
        ("AS112-TCP_Strict_False", "AS112-vDefend_Policies_TCP_Strict_False.csv"),
        ("AS113-Rules_Direction", "AS113-vDefend_Rules_Explicit_Direction.csv"),
        ("AS114-Deny_No_Log", "AS114-vDefend_Deny_Rules_No_Logging.csv"),
        ("AS115-Disabled_Rules", "AS115-vDefend_Disabled_Rules.csv"),
        ("AS116-ANY_ANY_Allow", "AS116-vDefend_Rules_ANY_ANY_Allow.csv"),
        ("AS117-Top100_Rules", "AS117-vDefend_Top100_Rules_Popularity.csv"),
    ]

    # GM-specific assessments
    gm_assessments = [
        ("GM01-Policies_Stateless", "GM01-Global_Policies_Stateless.csv"),
        ("GM02-TCP_Strict_False", "GM02-Global_TCP_Strict_False.csv"),
        ("GM03-ANY_ANY_Allow", "GM03-Global_Rules_ANY_ANY_Allow.csv"),
        ("GM04-Deny_No_Log", "GM04-Global_Deny_No_Logging.csv"),
        ("GM05-Disabled_Rules", "GM05-Global_Disabled_Rules.csv"),
        ("GM06-Explicit_Direction", "GM06-Global_Explicit_Direction.csv"),
        ("GM07-Rules_Zero_Hits", "GM07-Global_Rules_Zero_Hits.csv"),
        ("GM08-Top100_Rules", "GM08-Global_Top100_Popularity.csv"),
        ("GM09-Orphaned_Services", "GM09-Global_Orphaned_Services.csv"),
        ("GM10-Services_ALG", "GM10-Global_Services_ALG.csv"),
    ]

    # Load common assessments
    for sheet_name, csv_file in common_assessments:
        try:
            assessment_files[sheet_name] = pandas.read_csv(
                f"./Artifacts_Assessment/{csv_file}", na_filter=False)
        except FileNotFoundError:
            pass

    # Load LM assessments if applicable
    if is_lm:
        for sheet_name, csv_file in lm_assessments:
            try:
                assessment_files[sheet_name] = pandas.read_csv(
                    f"./Artifacts_Assessment/{csv_file}", na_filter=False)
            except FileNotFoundError:
                pass

    # Load GM assessments if applicable
    if is_gm:
        for sheet_name, csv_file in gm_assessments:
            try:
                assessment_files[sheet_name] = pandas.read_csv(
                    f"./Artifacts_Assessment/{csv_file}", na_filter=False)
            except FileNotFoundError:
                pass

    try:
        with pandas.ExcelWriter(input_file, engine='openpyxl', mode='a', if_sheet_exists='replace') as writer:
            # Write all assessment sheets
            for sheet_name, df in assessment_files.items():
                df.to_excel(writer, sheet_name=sheet_name, index=False)

            # Auto-size columns for all assessment sheets
            for sheet_name in writer.sheets:
                if sheet_name.startswith("AS") or sheet_name.startswith("GM"):
                    worksheet = writer.sheets[sheet_name]
                    for column in worksheet.columns:
                        max_length = 0
                        column_letter = column[0].column_letter
                        for cell in column:
                            try:
                                if cell.value:
                                    cell_length = len(str(cell.value))
                                    if cell_length > max_length:
                                        max_length = cell_length
                            except:
                                pass
                        adjusted_width = min(max_length + 2, 100)
                        worksheet.column_dimensions[column_letter].width = adjusted_width

            print(
                '\033[92m' + f"SUCCESS: The assessment extract is appended to {input_file} as additional sheets / tabs" + '\033[0m' + "\n")
            print(
                '\033[96m' + f"Total assessment sheets added: {len(assessment_files)}" + '\033[0m' + "\n")
    except Exception as e:
        print(
            '\033[91m' + f"FAILURE: Assessment Spreadsheet Export failed. Error: {str(e)}. Please check \"./Artifacts_Assessment\" directory for the csv files " + '\033[0m' + "\n")

    # Generate HTML Report
    if getattr(args, 'html', True):
        try:
            from nsx_modules.html_report import HTMLReportGenerator
            print('\033[96m' +
                  "Generating HTML Assessment Report..." + '\033[0m')
            html_gen = HTMLReportGenerator(input_file)
            html_file = html_gen.generate_report()
            print(
                '\033[92m' + f"SUCCESS: HTML report generated: {html_file}" + '\033[0m' + "\n")
        except Exception as e:
            print(
                '\033[93m' + f"WARNING: HTML report generation failed: {str(e)}" + '\033[0m' + "\n")
    else:
        print(
            '\033[93m' + "HTML report generation skipped (--no-html flag used)" + '\033[0m' + "\n")
