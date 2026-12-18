'''This module has methods related to NSX DFW Assessment '''
__version__ = 1.1
__author__ = "Harikrishnan T"

import pandas
import ipaddress
from tqdm import tqdm


class NsxAssessment():
    def __init__(self, input_file):
        self.input_file = f"./{input_file}"

        # Detect if this is a GM or LM file
        try:
            xl = pandas.ExcelFile(self.input_file)
            self.is_gm = "Global Groups" in xl.sheet_names
            self.is_lm = "Security Groups" in xl.sheet_names

            # Set appropriate sheet names
            if self.is_gm:
                self.groups_sheet = "Global Groups"
                self.policies_sheet = "Global Policies"
                self.services_sheet = "Security Services"
            else:
                self.groups_sheet = "Security Groups"
                self.policies_sheet = "Security Policies"
                self.services_sheet = "Security Services"
        except:
            # Default to LM if detection fails
            self.is_gm = False
            self.is_lm = True
            self.groups_sheet = "Security Groups"
            self.policies_sheet = "Security Policies"
            self.services_sheet = "Security Services"

    def assess_security_groups(self):
        df_input_groups = pandas.read_excel(
            self.input_file, sheet_name=self.groups_sheet, na_filter=False)

        # For GM files, rename Path column to ID for compatibility
        if 'Path' in df_input_groups.columns and 'ID' not in df_input_groups.columns:
            df_input_groups['ID'] = df_input_groups['Path']

        # 1. Assess groups with only IP Addresses as members
        dict_csv_headers = {
            "Name": [],
            "ID": [],
            "Member-Types": [],
            "DVPG": [],
            "DV Ports": [],
            "IP Addresses": [],
            "Virtual Machines": [],
            "Segments": [],
            "Segment Ports": [],
            "Has Dynamic Membership": [],
            "Parent Groups": [],
            "Related DFW Rules": [],
            "Tags defining membership": []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(
            f"./Artifacts_Assessment/AS01-vDefend_groups_IPbased.csv", header=True, index=False)
        for index, row in tqdm(df_input_groups.iterrows(), total=len(df_input_groups), desc="Assessment 1: IP Based Security Groups....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            if row["Member-Types"]:
                if len(row["Member-Types"].splitlines()) == 1 and row["Member-Types"].splitlines() == ["IPAddress"]:
                    dict_df_groups_ipbased = {
                        "Name": [row["Name"]],
                        "ID": [row["ID"]],
                        "Member-Types": [row["Member-Types"]],
                        "DVPG": [row["DVPG"]],
                        "DV Ports": [row["DV Ports"]],
                        "IP Addresses": [row["IP Addresses"]],
                        "Virtual Machines": [row["Virtual Machines"]],
                        "Segments": [row["Segments"]],
                        "Segment Ports": [row["Segment Ports"]],
                        "Has Dynamic Membership": [row["Has Dynamic Membership"]],
                        "Parent Groups": [row["Parent Groups"]],
                        "Related DFW Rules": [row["Related DFW Rules"]],
                        "Tags defining membership": [row["Tags defining membership"]]
                    }
                    df_df_groups_ipbased = pandas.DataFrame(
                        dict_df_groups_ipbased)
                    df_df_groups_ipbased.to_csv(
                        f"./Artifacts_Assessment/AS01-vDefend_groups_IPbased.csv", header=False, index=False, mode="a")
        print()

        # 2. Assess groups with null members
        dict_csv_headers = {
            "Name": [],
            "ID": [],
            "Member-Types": [],
            "DVPG": [],
            "DV Ports": [],
            "IP Addresses": [],
            "Virtual Machines": [],
            "Segments": [],
            "Segment Ports": [],
            "Has Dynamic Membership": [],
            "Parent Groups": [],
            "Related DFW Rules": [],
            "Tags defining membership": []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(
            f"./Artifacts_Assessment/AS02-vDefend_groups_empty.csv", header=True, index=False)
        for index, row in tqdm(df_input_groups.iterrows(), total=len(df_input_groups), desc="Assessment 2: Empty Security Groups....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            if not row["Member-Types"] and row["Name"] not in ["DefaultMaliciousIpGroup", "ServiceInsertion_NSGroup"]:
                dict_df_groups_empty = {
                    "Name": [row["Name"]],
                    "ID": [row["ID"]],
                    "Member-Types": [row["Member-Types"]],
                    "DVPG": [row["DVPG"]],
                    "DV Ports": [row["DV Ports"]],
                    "IP Addresses": [row["IP Addresses"]],
                    "Virtual Machines": [row["Virtual Machines"]],
                    "Segments": [row["Segments"]],
                    "Segment Ports": [row["Segment Ports"]],
                    "Has Dynamic Membership": [row["Has Dynamic Membership"]],
                    "Parent Groups": [row["Parent Groups"]],
                    "Related DFW Rules": [row["Related DFW Rules"]],
                    "Tags defining membership": [row["Tags defining membership"]]
                }
                df_df_groups_empty = pandas.DataFrame(dict_df_groups_empty)
                df_df_groups_empty.to_csv(
                    f"./Artifacts_Assessment/AS02-vDefend_groups_empty.csv", header=False, index=False, mode="a")
            else:  # Find groups with members not yet cleaned up and marked for deletion
                if row['DVPG'] == "" and row['DV Ports'] == "" and row['IP Addresses'] == "" and row['Virtual Machines'] == "" and row['Segments'] == "" and row['Segment Ports'] == "" and row["Name"] not in ["DefaultMaliciousIpGroup", "ServiceInsertion_NSGroup"]:
                    dict_df_groups_empty = {
                        "Name": [row["Name"]],
                        "ID": [row["ID"]],
                        "Member-Types": [row["Member-Types"]],
                        "DVPG": [row["DVPG"]],
                        "DV Ports": [row["DV Ports"]],
                        "IP Addresses": [row["IP Addresses"]],
                        "Virtual Machines": [row["Virtual Machines"]],
                        "Segments": [row["Segments"]],
                        "Segment Ports": [row["Segment Ports"]],
                        "Has Dynamic Membership": [row["Has Dynamic Membership"]],
                        "Parent Groups": [row["Parent Groups"]],
                        "Related DFW Rules": [row["Related DFW Rules"]],
                        "Tags defining membership": [row["Tags defining membership"]]
                    }
                    df_df_groups_empty = pandas.DataFrame(dict_df_groups_empty)
                    df_df_groups_empty.to_csv(
                        f"./Artifacts_Assessment/AS02-vDefend_groups_empty.csv", header=False, index=False, mode="a")

        print()

        # 3. Assess groups with Non-Tag based membership
        dict_csv_headers = {
            "Name": [],
            "ID": [],
            "Member-Types": [],
            "DVPG": [],
            "DV Ports": [],
            "IP Addresses": [],
            "Virtual Machines": [],
            "Segments": [],
            "Segment Ports": [],
            "Has Dynamic Membership": [],
            "Parent Groups": [],
            "Related DFW Rules": [],
            "Tags defining membership": []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(
            f"./Artifacts_Assessment/AS03-vDefend_groups_non-tag-based.csv", header=True, index=False)
        for index, row in tqdm(df_input_groups.iterrows(), total=len(df_input_groups), desc="Assessment 3: Non-Tag based Security Groups....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            if row["Member-Types"]:  # Consider non-empty groups
                if row["Tags defining membership"] == "[]":
                    dict_df_groups_notags = {
                        "Name": [row["Name"]],
                        "ID": [row["ID"]],
                        "Member-Types": [row["Member-Types"]],
                        "DVPG": [row["DVPG"]],
                        "DV Ports": [row["DV Ports"]],
                        "IP Addresses": [row["IP Addresses"]],
                        "Virtual Machines": [row["Virtual Machines"]],
                        "Segments": [row["Segments"]],
                        "Segment Ports": [row["Segment Ports"]],
                        "Has Dynamic Membership": [row["Has Dynamic Membership"]],
                        "Parent Groups": [row["Parent Groups"]],
                        "Related DFW Rules": [row["Related DFW Rules"]],
                        "Tags defining membership": [row["Tags defining membership"]]
                    }
                    df_df_groups_notags = pandas.DataFrame(
                        dict_df_groups_notags)
                    df_df_groups_notags.to_csv(
                        f"./Artifacts_Assessment/AS03-vDefend_groups_non-tag-based.csv", header=False, index=False, mode="a")
        print()

        # 4. Assess Nested groups
        dict_csv_headers = {
            "Name": [],
            "ID": [],
            "Member-Types": [],
            "DVPG": [],
            "DV Ports": [],
            "IP Addresses": [],
            "Virtual Machines": [],
            "Segments": [],
            "Segment Ports": [],
            "Has Dynamic Membership": [],
            "Parent Groups": [],
            "Related DFW Rules": [],
            "Tags defining membership": []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(
            f"./Artifacts_Assessment/AS04-vDefend_groups_nested.csv", header=True, index=False)
        for index, row in tqdm(df_input_groups.iterrows(), total=len(df_input_groups), desc="Assessment 4: Nested Security Groups....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            if row["Parent Groups"]:
                dict_df_groups_nested = {
                    "Name": [row["Name"]],
                    "ID": [row["ID"]],
                    "Member-Types": [row["Member-Types"]],
                    "DVPG": [row["DVPG"]],
                    "DV Ports": [row["DV Ports"]],
                    "IP Addresses": [row["IP Addresses"]],
                    "Virtual Machines": [row["Virtual Machines"]],
                    "Segments": [row["Segments"]],
                    "Segment Ports": [row["Segment Ports"]],
                    "Has Dynamic Membership": [row["Has Dynamic Membership"]],
                    "Parent Groups": [row["Parent Groups"]],
                    "Related DFW Rules": [row["Related DFW Rules"]],
                    "Tags": [row["Tags defining membership"]]
                }
                df_df_groups_nested = pandas.DataFrame(dict_df_groups_nested)
                df_df_groups_nested.to_csv(
                    f"./Artifacts_Assessment/AS04-vDefend_groups_nested.csv", header=False, index=False, mode="a")
        print()

        # 5. Assess groups not used in DFW and GFW
        dict_csv_headers = {
            "Name": [],
            "ID": [],
            "Member-Types": [],
            "DVPG": [],
            "DV Ports": [],
            "IP Addresses": [],
            "Virtual Machines": [],
            "Segments": [],
            "Segment Ports": [],
            "Has Dynamic Membership": [],
            "Parent Groups": [],
            "Related DFW Rules": [],
            "Tags defining membership": []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(
            f"./Artifacts_Assessment/AS05-vDefend_groups_notusedin_DFW_GFW.csv", header=True, index=False)
        for index, row in tqdm(df_input_groups.iterrows(), total=len(df_input_groups), desc="Assessment 5: Security Groups not used in DFW & GFW....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            if not row["Related DFW Rules"]:
                dict_df_groups_non_dfw_gfw = {
                    "Name": [row["Name"]],
                    "ID": [row["ID"]],
                    "Member-Types": [row["Member-Types"]],
                    "DVPG": [row["DVPG"]],
                    "DV Ports": [row["DV Ports"]],
                    "IP Addresses": [row["IP Addresses"]],
                    "Virtual Machines": [row["Virtual Machines"]],
                    "Segments": [row["Segments"]],
                    "Segment Ports": [row["Segment Ports"]],
                    "Has Dynamic Membership": [row["Has Dynamic Membership"]],
                    "Parent Groups": [row["Parent Groups"]],
                    "Related DFW Rules": [row["Related DFW Rules"]],
                    "Tags defining membership": [row["Tags defining membership"]]
                }
                df_df_groups_non_dfw_gfw = pandas.DataFrame(
                    dict_df_groups_non_dfw_gfw)
                df_df_groups_non_dfw_gfw.to_csv(
                    f"./Artifacts_Assessment/AS05-vDefend_groups_notusedin_DFW_GFW.csv", header=False, index=False, mode="a")
        print()

        # 6. Assess groups with same effective members
        dict_csv_headers = {
            "Name": [],
            "ID": [],
            "Member-Types": [],
            "DVPG": [],
            "DV Ports": [],
            "IP Addresses": [],
            "Virtual Machines": [],
            "Segments": [],
            "Segment Ports": [],
            "Has Dynamic Membership": [],
            "Parent Groups": [],
            "Related DFW Rules": [],
            "Tags defining membership": []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(
            f"./Artifacts_Assessment/AS06-vDefend_groups_similar_effective_members.csv", header=True, index=False)
        duplicates_df_input_groups = df_input_groups[df_input_groups.duplicated(
            subset=['Member-Types', 'DVPG', 'DV Ports', 'IP Addresses', 'Virtual Machines', 'Segments', 'Segment Ports'], keep=False)]
        sorted_duplicates_df_input_groups = duplicates_df_input_groups.sort_values(
            by=['Member-Types', 'DVPG', 'DV Ports', 'IP Addresses', 'Virtual Machines', 'Segments', 'Segment Ports'])
        for index, row in tqdm(sorted_duplicates_df_input_groups.iterrows(), total=len(sorted_duplicates_df_input_groups), desc="Assessment 6: Security Groups with similar effective members....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            if row['DVPG'] or row['DV Ports'] or row['IP Addresses'] or row['Virtual Machines'] or row['Segments'] or row['Segment Ports']:
                dict_df_sorted_duplicates_df_input_groups = {
                    "Name": [row["Name"]],
                    "ID": [row["ID"]],
                    "Member-Types": [row["Member-Types"]],
                    "DVPG": [row["DVPG"]],
                    "DV Ports": [row["DV Ports"]],
                    "IP Addresses": [row["IP Addresses"]],
                    "Virtual Machines": [row["Virtual Machines"]],
                    "Segments": [row["Segments"]],
                    "Segment Ports": [row["Segment Ports"]],
                    "Has Dynamic Membership": [row["Has Dynamic Membership"]],
                    "Parent Groups": [row["Parent Groups"]],
                    "Related DFW Rules": [row["Related DFW Rules"]],
                    "Tags defining membership": [row["Tags defining membership"]]
                }
                df_sorted_duplicates_df_input_groups = pandas.DataFrame(
                    dict_df_sorted_duplicates_df_input_groups)
                df_sorted_duplicates_df_input_groups.to_csv(
                    f"./Artifacts_Assessment/AS06-vDefend_groups_similar_effective_members.csv", header=False, index=False, mode="a")
        print()

        # 7. Assess Groups with only static membership
        dict_csv_headers = {
            "Name": [],
            "ID": [],
            "Member-Types": [],
            "DVPG": [],
            "DV Ports": [],
            "IP Addresses": [],
            "Virtual Machines": [],
            "Segments": [],
            "Segment Ports": [],
            "Has Dynamic Membership": [],
            "Parent Groups": [],
            "Related DFW Rules": [],
            "Tags defining membership": []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(
            f"./Artifacts_Assessment/AS07-vDefend_groups_only_static_membership.csv", header=True, index=False)
        for index, row in tqdm(df_input_groups.iterrows(), total=len(df_input_groups), desc="Assessment 7: Security Groups with only static membership....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            if row["Has Dynamic Membership"] == "No":
                dict_df_static_groups = {
                    "Name": [row["Name"]],
                    "ID": [row["ID"]],
                    "Member-Types": [row["Member-Types"]],
                    "DVPG": [row["DVPG"]],
                    "DV Ports": [row["DV Ports"]],
                    "IP Addresses": [row["IP Addresses"]],
                    "Virtual Machines": [row["Virtual Machines"]],
                    "Segments": [row["Segments"]],
                    "Segment Ports": [row["Segment Ports"]],
                    "Has Dynamic Membership": [row["Has Dynamic Membership"]],
                    "Parent Groups": [row["Parent Groups"]],
                    "Related DFW Rules": [row["Related DFW Rules"]],
                    "Tags defining membership": [row["Tags defining membership"]]
                }
                df_static_groups = pandas.DataFrame(dict_df_static_groups)
                df_static_groups.to_csv(
                    f"./Artifacts_Assessment/AS07-vDefend_groups_only_static_membership.csv", header=False, index=False, mode="a")
        print()

        # 8. Map IP Based Groups with VMs in Inventory (Optimized with timeout)
        # Skip for Global Manager (no VM inventory available)
        if self.is_gm:
            print('\033[96m' + "Skipping IP-to-VM mapping assessment (AS12) - Not applicable for Global Manager" + '\033[0m')
            dict_df_group_mapping = {
                "Group Name": [],
                "Membership-Types": [],
                "Group Members": [],
                "Mapped VMs": [],
                "Unmapped IP": [],
                "Missed": [],
            }
            df_group_mapping = pandas.DataFrame(dict_df_group_mapping)
            df_group_mapping.to_csv(
                f"./Artifacts_Assessment/AS12-vDefend_groups_vm_mapping.csv", header=True, index=False)
            return
        
        dict_df_group_mapping = {
            "Group Name": [],
            "Membership-Types": [],
            "Group Members": [],
            "Mapped VMs": [],
            "Unmapped IP": [],
            "Missed": [],
        }
        df_group_mapping = pandas.DataFrame(dict_df_group_mapping)
        df_group_mapping.to_csv(
            f"./Artifacts_Assessment/AS12-vDefend_groups_vm_mapping.csv", header=True, index=False)

        df_input_inv_vms = pandas.read_excel(
            self.input_file, sheet_name="Inventory VMs", na_filter=False)

        # Build a dictionary of IP to VM mappings for faster lookup
        ip_to_vm_map = {}
        for index2, row2 in df_input_inv_vms.iterrows():
            for ip in row2["Effective IP Addresses"].splitlines():
                if ip not in ip_to_vm_map:
                    ip_to_vm_map[ip] = []
                ip_to_vm_map[ip].append(row2["Name"])

        import time
        import signal

        # Timeout handler for IP-based group mapping
        class TimeoutException(Exception):
            pass

        def timeout_handler(signum, frame):
            raise TimeoutException("IP mapping timeout")

        # Set timeout to 300 seconds (5 minutes) per group
        TIMEOUT_SECONDS = 300

        for index, row in tqdm(df_input_groups.iterrows(), total=len(df_input_groups), desc="Assessment 8: Mapping IP Based Security Groups with possible VMs in Inventory....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            if len(row["Member-Types"].splitlines()) == 1 and row["Member-Types"].splitlines() == ["IPAddress"]:
                try:
                    # Set alarm for timeout (Unix-like systems only)
                    if hasattr(signal, 'SIGALRM'):
                        signal.signal(signal.SIGALRM, timeout_handler)
                        signal.alarm(TIMEOUT_SECONDS)

                    start_time = time.time()
                    list_all_grp_ipaddress = []

                    # Expand IP ranges and networks
                    for each_ip_entry in row["IP Addresses"].splitlines():
                        # Check timeout for Windows systems
                        if not hasattr(signal, 'SIGALRM') and (time.time() - start_time) > TIMEOUT_SECONDS:
                            raise TimeoutException("IP mapping timeout")

                        if "-" in each_ip_entry:
                            start_ip = ipaddress.IPv4Address(
                                each_ip_entry[:each_ip_entry.find("-")])
                            end_ip = ipaddress.IPv4Address(
                                each_ip_entry[each_ip_entry.find("-") + len("-"):])
                            current_ip = start_ip
                            # Limit IP range expansion to prevent excessive processing
                            ip_count = 0
                            while current_ip <= end_ip and ip_count < 10000:
                                list_all_grp_ipaddress.append(str(current_ip))
                                current_ip += 1
                                ip_count += 1
                        elif "/" in each_ip_entry:
                            try:
                                network = ipaddress.ip_network(
                                    each_ip_entry, strict=False)
                                # Limit network expansion to prevent excessive processing
                                ip_count = 0
                                for ip in network:
                                    if ip_count >= 10000:
                                        break
                                    list_all_grp_ipaddress.append(str(ip))
                                    ip_count += 1
                            except ValueError as e:
                                # Skip invalid network entries
                                pass
                        else:
                            try:
                                ip_obj = ipaddress.ip_address(each_ip_entry)
                                if isinstance(ip_obj, ipaddress.IPv4Address):
                                    list_all_grp_ipaddress.append(str(ip_obj))
                            except ValueError:
                                pass

                    # Use optimized dictionary lookup instead of nested loops
                    mapped_vm = []
                    unmatched_ip = []
                    miss_counter = 0

                    for each_ip_entry in list_all_grp_ipaddress:
                        # Check timeout for Windows systems
                        if not hasattr(signal, 'SIGALRM') and (time.time() - start_time) > TIMEOUT_SECONDS:
                            raise TimeoutException("IP mapping timeout")

                        if each_ip_entry in ip_to_vm_map:
                            for vm_name in ip_to_vm_map[each_ip_entry]:
                                mapped_vm.append(
                                    vm_name + " | " + each_ip_entry)
                        else:
                            unmatched_ip.append(each_ip_entry)
                            miss_counter += 1

                    # Cancel alarm
                    if hasattr(signal, 'SIGALRM'):
                        signal.alarm(0)

                    dict_data_group_mapping = {
                        "Group Name": [row["Name"]],
                        "Membership-Types": [row["Member-Types"]],
                        "Group Members": [row["IP Addresses"]],
                        "Mapped VMs": ["\n".join(mapped_vm)],
                        "Unmapped IP": ["\n".join(unmatched_ip)],
                        "Missed": [miss_counter],
                    }
                    df_data_group_mapping = pandas.DataFrame(
                        dict_data_group_mapping)
                    df_data_group_mapping.to_csv(
                        f"./Artifacts_Assessment/AS12-vDefend_groups_vm_mapping.csv", header=False, mode="a", index=False)

                except TimeoutException:
                    # Handle timeout - write partial results
                    print(
                        f"\nTimeout processing group: {row['Name']}. Skipping...")
                    dict_data_group_mapping = {
                        "Group Name": [row["Name"]],
                        "Membership-Types": [row["Member-Types"]],
                        "Group Members": [row["IP Addresses"]],
                        "Mapped VMs": ["TIMEOUT - Processing exceeded time limit"],
                        "Unmapped IP": ["TIMEOUT"],
                        "Missed": ["N/A"],
                    }
                    df_data_group_mapping = pandas.DataFrame(
                        dict_data_group_mapping)
                    df_data_group_mapping.to_csv(
                        f"./Artifacts_Assessment/AS12-vDefend_groups_vm_mapping.csv", header=False, mode="a", index=False)

                    # Cancel alarm
                    if hasattr(signal, 'SIGALRM'):
                        signal.alarm(0)
                    continue
        print()

    def assess_inventory_vms(self):
        # Skip VM assessments for Global Manager (no VM inventory available)
        if self.is_gm:
            print('\033[96m' + "Skipping VM assessments (AS08, AS09) - Not applicable for Global Manager" + '\033[0m')
            # Create empty CSV files for consistency
            dict_csv_headers = {
                "Name": [],
                "Resource Type": [],
                "Type": [],
                "Operating System": [],
                "Hostname": [],
                "Power State": [],
                "ESXi Host": [],
                "Associated Groups": [],
                "Orphaned?": [],
                "Tags": []
            }
            df_csv_headers = pandas.DataFrame(dict_csv_headers)
            df_csv_headers.to_csv(
                f"./Artifacts_Assessment/AS08-vDefend_VMs_without_membership.csv", header=True, index=False)
            df_csv_headers.to_csv(
                f"./Artifacts_Assessment/AS09-vDefend_VMs_without_tags.csv", header=True, index=False)
            return
        
        df_input_inv_vms = pandas.read_excel(
            self.input_file, sheet_name="Inventory VMs", na_filter=False)

        # 8. Asses VMs not part of any security group
        dict_csv_headers = {
            "Name": [],
            "Resource Type": [],
            "Type": [],
            "Operating System": [],
            "Hostname": [],
            "Power State": [],
            "ESXi Host": [],
            "Associated Groups": [],
            "Orphaned?": [],
            "Tags": []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(
            f"./Artifacts_Assessment/AS08-vDefend_VMs_without_membership.csv", header=True, index=False)
        for index, row in tqdm(df_input_inv_vms.iterrows(), total=len(df_input_inv_vms), desc="Assessment 9: Inventory VMs without group membership....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            if row["Orphaned?"] == "Yes":
                dict_df_orphan_vms = {
                    "Name": [row["Name"]],
                    "Resource Type": [row["Resource Type"]],
                    "Type": [row["Type"]],
                    "Operating System": [row["Operating System"]],
                    "Hostname": [row["Hostname"]],
                    "Power State": [row["Power State"]],
                    "ESXi Host": [row["ESXi Host"]],
                    "Associated Groups": [row["Associated Groups"]],
                    "Orphaned?": [row["Orphaned?"]],
                    "Tags": [row["Tags"]]
                }
                df_orphan_vms = pandas.DataFrame(dict_df_orphan_vms)
                df_orphan_vms.to_csv(
                    f"./Artifacts_Assessment/AS08-vDefend_VMs_without_membership.csv", header=False, mode="a", index=False)
        print()

        # 9. Asses VMs without security tags
        dict_csv_headers = {
            "Name": [],
            "Resource Type": [],
            "Type": [],
            "Operating System": [],
            "Hostname": [],
            "Power State": [],
            "ESXi Host": [],
            "Associated Groups": [],
            "Orphaned?": [],
            "Tags": []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(
            f"./Artifacts_Assessment/AS09-vDefend_VMs_without_tags.csv", header=True, index=False)
        for index, row in tqdm(df_input_inv_vms.iterrows(), total=len(df_input_inv_vms), desc="Assessment 10: Inventory VMs without security tags....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            if row["Tags"] == "\"NONE\"":
                dict_df_vms_no_tags = {
                    "Name": [row["Name"]],
                    "Resource Type": [row["Resource Type"]],
                    "Type": [row["Type"]],
                    "Operating System": [row["Operating System"]],
                    "Hostname": [row["Hostname"]],
                    "Power State": [row["Power State"]],
                    "ESXi Host": [row["ESXi Host"]],
                    "Associated Groups": [row["Associated Groups"]],
                    "Orphaned?": [row["Orphaned?"]],
                    "Tags": [row["Tags"]]
                }
                df_vms_no_tags = pandas.DataFrame(dict_df_vms_no_tags)
                df_vms_no_tags.to_csv(
                    f"./Artifacts_Assessment/AS09-vDefend_VMs_without_tags.csv", header=False, mode="a", index=False)
        print()

    def assess_security_policies(self):
        df_input_policies = pandas.read_excel(
            self.input_file, sheet_name="Security Policies", na_filter=False)

    # 10. Assess Security rules with zero hits
        dict_csv_headers = {
            "DFW Category": [],
            "Policy": [],
            "Stateful?": [],
            "TCP Strict?": [],
            "Policy Scope": [],
            "Rule": [],
            "Rule ID": [],
            "Source Excluded?": [],
            "Source": [],
            "Destination Excluded?": [],
            "Destination": [],
            "Services": [],
            "Context Profiles": [],
            "Action": [],
            "Logged?": [],
            "Rule Scope": [],
            "Disabled?": [],
            "Directionality": [],
            "Hit Count": [],
            "Byte Count": [],
            "Popularity Index": []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(
            f"./Artifacts_Assessment/AS10-vDefend_Rules_with_Zero_Hits.csv", header=True, index=False)
        for index, row in tqdm(df_input_policies.iterrows(), total=len(df_input_policies), desc="Assessment 11: Security Rules with Zero Hit count....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            if row["Hit Count"] == "0":
                dict_df_rules_nohits = {
                    "DFW Category": [row["DFW Category"]],
                    "Policy": [row["Policy"]],
                    "Stateful?": [row["Stateful?"]],
                    "TCP Strict?": [row["TCP Strict?"]],
                    "Policy Scope": [row["Policy Scope"]],
                    "Rule": [row["Rule"]],
                    "Rule ID": [row["Rule ID"]],
                    "Source Excluded?": [row["Source Excluded?"]],
                    "Source": [row["Source"]],
                    "Destination Excluded?": [row["Destination Excluded?"]],
                    "Destination": [row["Destination"]],
                    "Services": [row["Services"]],
                    "Context Profiles": [row["Context Profiles"]],
                    "Action": [row["Action"]],
                    "Logged?": [row["Logged?"]],
                    "Rule Scope": [row["Rule Scope"]],
                    "Disabled?": [row["Disabled?"]],
                    "Directionality": [row["Directionality"]],
                    "Hit Count": [row["Hit Count"]],
                    "Byte Count": [row["Byte Count"]],
                    "Popularity Index": [row["Popularity Index"]]
                }
                df_rules_nohits = pandas.DataFrame(dict_df_rules_nohits)
                df_rules_nohits.to_csv(
                    f"./Artifacts_Assessment/AS10-vDefend_Rules_with_Zero_Hits.csv", header=False, index=False, mode="a")
        print()

    # 11. Assess Security Policies that are stateless
        dict_csv_headers = {
            "DFW Category": [],
            "Policy": [],
            "Stateful?": [],
            "TCP Strict?": [],
            "Policy Scope": [],
            "Rule": [],
            "Rule ID": [],
            "Source Excluded?": [],
            "Source": [],
            "Destination Excluded?": [],
            "Destination": [],
            "Services": [],
            "Context Profiles": [],
            "Action": [],
            "Logged?": [],
            "Rule Scope": [],
            "Disabled?": [],
            "Directionality": [],
            "Hit Count": [],
            "Byte Count": [],
            "Popularity Index": []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(
            f"./Artifacts_Assessment/AS11-vDefend_Policies_Stateless.csv", header=True, index=False)
        for index, row in tqdm(df_input_policies.iterrows(), total=len(df_input_policies), desc="Assessment 12: Security Policies that are Stateless....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            if row["Stateful?"] == False:
                dict_df_policies_stateless = {
                    "DFW Category": [row["DFW Category"]],
                    "Policy": [row["Policy"]],
                    "Stateful?": [row["Stateful?"]],
                    "TCP Strict?": [row["TCP Strict?"]],
                    "Policy Scope": [row["Policy Scope"]],
                    "Rule": [row["Rule"]],
                    "Rule ID": [row["Rule ID"]],
                    "Source Excluded?": [row["Source Excluded?"]],
                    "Source": [row["Source"]],
                    "Destination Excluded?": [row["Destination Excluded?"]],
                    "Destination": [row["Destination"]],
                    "Services": [row["Services"]],
                    "Context Profiles": [row["Context Profiles"]],
                    "Action": [row["Action"]],
                    "Logged?": [row["Logged?"]],
                    "Rule Scope": [row["Rule Scope"]],
                    "Disabled?": [row["Disabled?"]],
                    "Directionality": [row["Directionality"]],
                    "Hit Count": [row["Hit Count"]],
                    "Byte Count": [row["Byte Count"]],
                    "Popularity Index": [row["Popularity Index"]]
                }
                df_policies_stateless = pandas.DataFrame(
                    dict_df_policies_stateless)
                df_policies_stateless.to_csv(
                    f"./Artifacts_Assessment/AS11-vDefend_Policies_Stateless.csv", header=False, index=False, mode="a")
        print()
