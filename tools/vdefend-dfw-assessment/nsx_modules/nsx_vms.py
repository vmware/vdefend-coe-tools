'''This module has methods related to NSX Inventory VMs '''
__version__ = 1.1
__author__ = "Harikrishnan T"

import requests,pandas,sys,json, ipaddress
from tabulate import tabulate
from tqdm import tqdm

class NsxVirtualMachine:
    api_counter = 0
    def __init__ (self, url, headers, cookie):
        self._url = url
        self.headers = headers
        self.cookie = cookie
    
    def get_virtual_machines(self):
        '''Class method to list all the VMs in the default space'''
        self.list_all_vms = []
        self.list_vms_not_part_of_group = []
        cursor_value = ""
        while True:
            response = requests.get(self._url + "/policy/api/v1/fabric/virtual-machines", headers=self.headers, params={"cursor" : cursor_value}, cookies=self.cookie, verify=False)            
            NsxVirtualMachine.api_counter += 1
            if response:
                response_body = response.json()
                for each in response_body.get("results", []):
                    self.list_all_vms.append(each)
                cursor_value = response_body.get("cursor", "")
                if not cursor_value:
                    break
            else: 
                dict_skipped_settings = {
                    "Object" : ["NSX Virtual Machines API"],
                    "Name" : ["Virtual Machines"],
                    "ID" : ["/policy/api/v1/fabric/virtual-machines"],
                    "Setting" : ["Enumerate API response"],
                    "Json_body" : [json.dumps(response.json(), indent=4)]
                }        
                df_skipped_settings = pandas.DataFrame(dict_skipped_settings)
                df_skipped_settings.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
                print('\n' + '\033[33m' + f"WARNING: API call to '/policy/api/v1/fabric/virtual-machines' returned {response.status_code}" + '\033[0m' + "\n")
                break
        
        while True:
            response = requests.get(self._url + "/policy/api/v1/infra/realized-state/unassociated-virtual-machines", headers=self.headers, params={"cursor" : cursor_value}, cookies=self.cookie, verify=False)            
            NsxVirtualMachine.api_counter += 1
            if response:
                response_body = response.json()
                for each in response_body.get("results", []):
                    self.list_vms_not_part_of_group.append(each.get("display_name", "UNKNOWN"))
                cursor_value = response_body.get("cursor", "")
                if not cursor_value:
                    break
            else: 
                dict_skipped_settings = {
                    "Object" : ["NSX Virtual Machines API"],
                    "Name" : ["Unassociated Virtual Machines"],
                    "ID" : ["/policy/api/v1/infra/realized-state/unassociated-virtual-machines"],
                    "Setting" : ["Enumerate API response"],
                    "Json_body" : [json.dumps(response.json(), indent=4)]
                }        
                df_skipped_settings = pandas.DataFrame(dict_skipped_settings)
                df_skipped_settings.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
                print('\n' + '\033[33m' + f"WARNING: API call to '/policy/api/v1/infra/realized-state/unassociated-virtual-machines' returned {response.status_code}" + '\033[0m' + "\n")
                break
    
    def export_virtual_machines(self, dict_esxi_vspherecluster_vcenter):
        self.get_virtual_machines()        
        dict_csv_headers = {
            "Name" : [],
            "Resource Type" : [],
            "Type" : [],
            "Operating System" : [],
            "Hostname" : [],
            "Network Attachment" : [],
            "Effective IP Addresses" : [],
            "Power State" : [],
            "ESXi Host" : [],
            "vSphere Cluster" : [],
            "vCenter Server" : [],
            "NSX Enabled Host" : [],
            "Associated Groups" : [],
            "Orphaned?" : [],
            "Tags" : []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_Inventory_VMs_{self._url[len('https://'):]}.csv", header=True, index=False)

        for each in tqdm(self.list_all_vms, desc="Exporting vDefend Inventory VMs....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            esxi_host = each.get("source",{}).get("target_display_name", "NONE")
            list_group_assoc = []
            while True:
                response = requests.get(self._url + "/policy/api/v1/infra/virtual-machine-group-associations", headers=self.headers, params={"vm_external_id" : each.get("external_id", "NONE")}, cookies=self.cookie, verify=False)            
                NsxVirtualMachine.api_counter += 1
                if response:
                    response_body = response.json()
                    for each_grp in response_body.get("results", []):
                        if "/global-infra/" in each_grp.get("target_id", ""):
                            list_group_assoc.append(each_grp.get("target_display_name", "UNKNOWN") + " (Global)")
                        else:
                            list_group_assoc.append(each_grp.get("target_display_name", "UNKNOWN"))
                    cursor_value = response_body.get("cursor", "")
                    if not cursor_value:
                        break
                else:
                    break
            #Get VM IP details
            post_body = {
                "primary": {
                    "resource_type": "VirtualNetworkInterface",
                    "filters": [
                    {
                        "field_names": "owner_vm_id",
                        "value": each.get('external_id', '0'),
                        "case_sensitive": "true"
                    },
                    {
                        "field_names": "vm_local_id_on_host",
                        "value": each.get('local_id_on_host', '0'),
                        "case_sensitive": "true"
                    },
                    {
                        "field_names": "host_id",
                        "value": each.get('source', {}).get('target_id', 'xxxx'),
                        "case_sensitive": "true"
                    }
                    ]
                },
                "related": [
                    {
                    "resource_type": "LogicalPort OR SegmentPort OR VpcSubnetPort",
                    "join_condition": "attachment.id:lport_attachment_id",
                    "alias": "segmentPort"
                    },
                    {
                    "resource_type": "VirtualMachine",
                    "join_condition": "external_id:owner_vm_id",
                    "alias": "VirtualMachine",
                    "filters": [
                        {
                        "field_names": "!tags.tag",
                        "value": "NSX_POLICY_INTERNAL",
                        "case_sensitive": "true"
                        }
                    ]
                    }
                ],
                "context": "projects:ALL",
                "data_source": "ALL"
            }                
            response2 = requests.post(self._url + "/policy/api/v1/search/aggregate", headers=self.headers, cookies=self.cookie, json=post_body, params={"sort_by" : "display_name", "sort_ascending" : "true"}, verify=False)
            NsxVirtualMachine.api_counter += 1
            list_network_info = []
            list_effective_ip = []
            if response2:
                try:
                    for each_nic_entry in response2.json().get("results", []):
                        vnic = each_nic_entry.get("primary",{}).get("device_name", "UNKNOWN")
                        ipv4_addresses = []
                        list_dict_ip_addr_info_block = each_nic_entry.get("primary",{}).get("ip_address_info", [])
                        ip_address_info = [each_ip for each_ip_block in list_dict_ip_addr_info_block for each_ip in each_ip_block.get("ip_addresses", [])]
                        for each_ip_address in ip_address_info:
                            try:
                                ip_obj = ipaddress.ip_address(each_ip_address)
                                if isinstance(ip_obj, ipaddress.IPv4Address):
                                    ipv4_addresses.append(str(ip_obj))
                            except:
                                pass
                        list_effective_ip.extend(ipv4_addresses)
                        ipv4_addresses_to_str = ",".join(ipv4_addresses)
                        segment = ""
                        for each_related in each_nic_entry.get("related", []):
                            if each_related.get("alias") == "segmentPort":
                                for each_related_item in each_related.get("results", []):
                                    if each_related_item.get("resource_type") == "SegmentPort":
                                        segment = each_related_item.get("parent_path", "UNKNOWN")
                        list_network_info.append(vnic + " | " + ipv4_addresses_to_str + " | " + segment)
                except:
                    list_network_info = ["LOOKUP FAILED"]  
                    list_effective_ip = ["LOOKUP FAILED"]          

            dict_df = {
            "Name" : [each.get("display_name", "NONE")],
            "Resource Type" : [each.get("resource_type", "UNKNOWN")],
            "Type" : [each.get("type", "UNKNOWN")],
            "Operating System" : [each.get("guest_info", {}).get("os_name", "UNKNOWN")],
            "Hostname" : [each.get("guest_info", {}).get("computer_name", "UNKNOWN")],
            "Network Attachment" : ["\n".join(list_network_info)],
            "Effective IP Addresses" : ["\n".join(list_effective_ip)],
            "Power State" : [each.get("power_state", "UNKNOWN")],
            "ESXi Host" : [esxi_host],
            "vSphere Cluster" : [dict_esxi_vspherecluster_vcenter.get(esxi_host, ["UNKNOWN"])[0]],
            "vCenter Server" : [dict_esxi_vspherecluster_vcenter.get(esxi_host, ["UNKNOWN"])[1]],
            "NSX Enabled Host" : [dict_esxi_vspherecluster_vcenter.get(esxi_host, ["UNKNOWN"])[2]],
            "Associated Groups" : ["\n".join(list_group_assoc)],
            "Orphaned?" : ["Yes" if each.get("display_name") in self.list_vms_not_part_of_group else "No"],
            "Tags" : [json.dumps(each.get("tags", "NONE"), indent=4)]
            }
            df = pandas.DataFrame(dict_df)
            df.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_Inventory_VMs_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
        print()