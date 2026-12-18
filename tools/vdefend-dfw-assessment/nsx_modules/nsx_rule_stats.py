"""
This module has methods related to DFW Rule stats from host transport nodes.

This module provides functionality to collect and export DFW rule statistics
from ESXi hosts via SSH connections.
"""
__version__ = 1.1
__author__ = "Harikrishnan T"

import sys

import pandas
import paramiko
from tabulate import tabulate
from tqdm import tqdm


class RuleStats:
    """
    Class to collect DFW rule statistics from ESXi hosts.

    This class provides methods to test SSH connectivity and retrieve
    VM and ESXi host rule statistics via SSH commands.

    Attributes:
        _url (str): NSX Manager URL
        headers (dict): HTTP headers for API requests
        cookie (dict): Session cookie for authentication
    """

    def __init__(self, url, headers, cookie):
        """
        Initialize RuleStats object.

        Args:
            url (str): NSX Manager URL
            headers (dict): HTTP headers for API requests
            cookie (dict): Session cookie for authentication
        """
        self._url = url
        self.headers = headers
        self.cookie = cookie

    def test_ssh(self):
        """
        Test SSH connectivity to all ESXi hosts defined in the input CSV.

        Reads the input_ssh_spec CSV file and attempts to connect to each
        ESXi host. Exits the script if any connection fails.

        Raises:
            SystemExit: If any SSH connection fails
        """
        df_transport_nodes = pandas.read_csv(
            f"input_ssh_spec_{self._url[len('https://'):]}.csv", na_filter=False)
        failed_connections = []
        for index, row in tqdm(df_transport_nodes.iterrows(), total=len(df_transport_nodes), desc="Testing SSH access to ESXi hosts....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            # Create an SSH client instance
            client = paramiko.SSHClient()
            # Automatically add the server's host key
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            # Connect to the remote server
            try:
                client.connect(hostname=row["IP Address"], port=row["SSH Port"],
                               username=row["Username"], password=row["Password"])
            except paramiko.AuthenticationException:
                failed_connections.append(
                    [row["Hostname"], ["Authentication failed, please check your credentials"]])
            except paramiko.SSHException as e:
                failed_connections.append(
                    [row["Hostname"], f"SSH connection error: {e}"])
            except Exception as e:
                failed_connections.append(
                    [row["Hostname"], f"An unexpected error occurred: {e}"])
            finally:
                client.close()

        if failed_connections:
            print(tabulate(failed_connections, headers=[
                  "Host", "Error"], showindex=True, tablefmt="fancy_grid"))
            print(
                "\n" + '\033[91m' + "ERROR: SSH Connections to the above ESXi Transport nodes failed." + '\033[0m' + "\n")
            sys.exit()
        print()

    def get_vm_rule_stats(self):
        """
        Collect DFW rule statistics for all VMs on ESXi hosts.

        Connects to each ESXi host via SSH and retrieves:
        - Applied DFW rules per VM interface
        - Rule counts and consumption percentages
        - Active connection counts

        Exports results to CSV file in Artifacts_rulestats directory.
        """
        dict_df_csv_headers = {
            "VM Name": [],
            "ESXi Transport Node": [],
            "NSX Enabled?": [],
            "DvFilter": [],
            "Applied DFW rules": [],
            "Rule Count": [],
            "Consumption": [],
            "Rule Stats": [],
            "Active Connections": []
        }
        df_csv_headers = pandas.DataFrame(dict_df_csv_headers)
        df_csv_headers.to_csv(
            f"./Artifacts_rulestats_{self._url[len('https://'):]}/vDefend_VM_Rule_Count_{self._url[len('https://'):]}.csv", header=True, index=False)

        df_transport_nodes = pandas.read_csv(
            f"input_ssh_spec_{self._url[len('https://'):]}.csv", na_filter=False)
        for index, row in tqdm(df_transport_nodes.iterrows(), total=len(df_transport_nodes), desc="Exporting vDefend DFW VM Rule Stats from ESXi hosts....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(hostname=row["IP Address"], port=row["SSH Port"],
                           username=row["Username"], password=row["Password"])
            if client.get_transport() is not None and client.get_transport().is_active():
                stdin, stdout, stderr = client.exec_command(
                    "summarize-dvfilter | grep -A 1000 vmm")
                # Read the output
                output = stdout.read().decode('utf-8')  # output in str
                error = stderr.read().decode('utf-8')
                if output:
                    output_list = output.split("world ")
                    for each_entry in output_list:
                        vm_name = each_entry[each_entry.find(
                            "vmm0:") + len("vmm0:"): each_entry.find(" vcUuid:")]
                        # Get dvfilter of all interfaces of VMs
                        start_idx_namestr = 0
                        start_idx_agentnamestr = 0
                        list_dvfilter = []
                        while True:
                            current_idx_namestr = each_entry.find(
                                "name: ", start_idx_namestr)
                            current_idx_agentnamestr = each_entry.find(
                                "\n   agentName: ", start_idx_agentnamestr)
                            if current_idx_namestr != -1 and current_idx_agentnamestr != -1:
                                list_dvfilter.append(
                                    each_entry[current_idx_namestr + len("name: "): current_idx_agentnamestr])
                                start_idx_namestr = current_idx_namestr + \
                                    len("name: ")
                                start_idx_agentnamestr = current_idx_agentnamestr + \
                                    len("\n   agentName: ")
                            else:
                                break
                        for each_dvfilter in list_dvfilter:
                            # Get rule details
                            stdin1, stdout1, stderr1 = client.exec_command(
                                f"vsipioctl getrules -f {each_dvfilter}")
                            output1 = stdout1.readlines()
                            applied_rules = []
                            for each_entry in output1:
                                each_entry_stripped = each_entry.strip()
                                if each_entry_stripped.startswith("rule "):
                                    applied_rules.append(
                                        each_entry_stripped[: each_entry_stripped.find(" at")])

                            # Get rule statistics
                            stdin2, stdout2, stderr2 = client.exec_command(
                                f"vsipioctl getrules -s -f {each_dvfilter}")
                            output2 = stdout2.readlines()
                            rule_stats = []
                            for each_entry2 in output2:
                                each_entry_stripped2 = each_entry2.strip()
                                if each_entry_stripped2.startswith("rule "):
                                    rule_stats.append(each_entry_stripped2)

                            # Get Connections
                            stdin3, stdout3, stderr3 = client.exec_command(
                                f"vsipioctl getconncount -f {each_dvfilter}")
                            output3 = stdout3.read().decode('utf-8')
                            conn_count = output3[len(
                                "Active connection count : "):]

                            dict_df_csv = {
                                "VM Name": [vm_name],
                                "ESXi Transport Node": [row["Hostname"]],
                                "NSX Enabled?": ["YES" if applied_rules else "NO"],
                                "DvFilter": [each_dvfilter],
                                "Applied DFW rules": ["\n".join(applied_rules)],
                                "Rule Count": [f"{len(applied_rules)} / 4000"],
                                "Consumption": [f"{round(len(applied_rules)/40, 3)}%"],
                                "Rule Stats": ["\n".join(rule_stats)],
                                "Active Connections": [conn_count]
                            }
                            df_csv = pandas.DataFrame(dict_df_csv)
                            df_csv.to_csv(
                                f"./Artifacts_rulestats_{self._url[len('https://'):]}/vDefend_VM_Rule_Count_{self._url[len('https://'):]}.csv", header=False, index=False, mode="a")
        print()

    def get_esxi_rule_stats(self):
        """
        Collect DFW rule statistics for ESXi hosts.

        Connects to each ESXi host via SSH and retrieves:
        - Total DFW rules on the host
        - Rule consumption percentage
        - VSIP memory consumption

        Exports results to CSV file in Artifacts_rulestats directory.
        """
        dict_df_csv_headers = {
            "ESXi Transport Node": [],
            "Total DFW rules": [],
            "Consumption": [],
            "VSIP Memory Consumed": []
        }
        df_csv_headers = pandas.DataFrame(dict_df_csv_headers)
        df_csv_headers.to_csv(
            f"./Artifacts_rulestats_{self._url[len('https://'):]}/vDefend_ESXi_Rule_Count_{self._url[len('https://'):]}.csv", header=True, index=False)

        df_transport_nodes = pandas.read_csv(
            f"input_ssh_spec_{self._url[len('https://'):]}.csv", na_filter=False)
        for index, row in tqdm(df_transport_nodes.iterrows(), total=len(df_transport_nodes), desc="Exporting vDefend DFW Host Rule Stats from ESXi hosts....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(hostname=row["IP Address"], port=row["SSH Port"],
                           username=row["Username"], password=row["Password"])
            if client.get_transport() is not None and client.get_transport().is_active():
                stdin, stdout, stderr = client.exec_command(
                    'for a in $(vsipioctl getfilters | grep sfw | awk \'{print $4}\'); do vsipioctl getrules -f $a; done | grep \'rule \' | wc -l')
                output = stdout.read().decode('utf-8')  # output in str
                total_rules = int(output)

                stdin1, stdout1, stderr1 = client.exec_command(
                    'vsipioctl getmeminfo')
                output1 = stdout1.read().decode('utf-8')  # output in str
                vsip_mem = output1[output1.find("(", output1.find("Total VSIP Mem In Use =")) + len(
                    "("): output1.find(")", output1.find("Total VSIP Mem In Use ="))]

                dict_df_csv = {
                    "ESXi Transport Node": [row["Hostname"]],
                    "Total DFW rules": [f"{total_rules} / 120000"],
                    "Consumption": [f"{round(total_rules/1200, 2)}%"],
                    "VSIP Memory Consumed": [vsip_mem]
                }
                df_csv = pandas.DataFrame(dict_df_csv)
                df_csv.to_csv(
                    f"./Artifacts_rulestats_{self._url[len('https://'):]}/vDefend_ESXi_Rule_Count_{self._url[len('https://'):]}.csv", header=False, index=False, mode="a")
        print()
