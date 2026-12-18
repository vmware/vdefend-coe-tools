'''This module has methods related to host transport nodes '''
__version__ = 1.1
__author__ = "Harikrishnan T"

import pandas, json, requests
from tqdm import tqdm

class NsxHostTransportNode:
    api_counter = 0
    def __init__ (self, url, headers, cookie):
        self._url = url
        self.headers = headers
        self.cookie = cookie

    def get_compute_collections(self):
        '''Class method to get the list of all vSphere clusters'''
        self.dict_compute_collections_id_name = {}
        self.list_nsx_prepared_hosts = []
        cursor_value = ""
        while True:
            response = requests.get(self._url + "/api/v1/fabric/compute-collections", headers=self.headers, params={"cursor" : cursor_value}, cookies=self.cookie, verify=False)            
            NsxHostTransportNode.api_counter += 1
            if response:
                response_body = response.json()
                for each in response_body.get("results", []):
                    if each.get("origin_type", "") == "VC_Cluster": #Response returns both clusters as well as resource pools
                        self.dict_compute_collections_id_name.update({
                            each.get("cm_local_id", "UNKNOWN") : each.get("display_name", "UNKNOWN")
                        })
                        #Get the list of NSX prepared hosts in the cluster
                        response = requests.get(self._url + "/api/v1/fabric/compute-collections/" + each.get("external_id", "") + "/member-status", headers=self.headers, cookies=self.cookie, verify=False) 
                        NsxHostTransportNode.api_counter += 1
                        if response:
                            for each_node in response.json().get("results", []):
                                self.list_nsx_prepared_hosts.append(each_node.get("node_id", "UNKNOWN"))
                cursor_value = response_body.get("cursor", "")
                if not cursor_value:
                    break
            else: 
                dict_skipped_settings = {
                    "Object" : ["NSX Compute Collections API"],
                    "Name" : ["Compute Collections"],
                    "ID" : ["/api/v1/fabric/compute-collections"],
                    "Setting" : ["Enumerate API response"],
                    "Json_body" : [json.dumps(response.json(), indent=4)]
                }        
                df_skipped_settings = pandas.DataFrame(dict_skipped_settings)
                df_skipped_settings.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
                print('\n' + '\033[33m' + f"WARNING: API call to '/api/v1/fabric/compute-collections' returned {response.status_code}" + '\033[0m' + "\n")
                break

    def get_hosttransportnodes(self):
        '''Class method to list all the Host Transport Nodes in the default space'''
        self.list_all_tns = []
        cursor_value = ""
        while True:
            response = requests.get(self._url + "/policy/api/v1/transport-nodes", headers=self.headers, params={"cursor" : cursor_value}, cookies=self.cookie, verify=False)            
            NsxHostTransportNode.api_counter += 1
            if response:
                response_body = response.json()
                for each in response_body.get("results", []):
                    self.list_all_tns.append(each)
                cursor_value = response_body.get("cursor", "")
                if not cursor_value:
                    break
            else: 
                dict_skipped_settings = {
                    "Object" : ["NSX Transport Nodes API"],
                    "Name" : ["Transport Nodes"],
                    "ID" : ["/policy/api/v1/transport-nodes"],
                    "Setting" : ["Enumerate API response"],
                    "Json_body" : [json.dumps(response.json(), indent=4)]
                }        
                df_skipped_settings = pandas.DataFrame(dict_skipped_settings)
                df_skipped_settings.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
                print('\n' + '\033[33m' + f"WARNING: API call to '/policy/api/v1/transport-nodes' returned {response.status_code}" + '\033[0m' + "\n")
                break
    
    def export_hosttransportnodes(self):
        self.get_compute_collections()
        self.get_hosttransportnodes()

        #DF headers for input_ssh_spec for customer input for Task 2
        for each_item in tqdm(range(1), desc="Generating ESXi SSH Spec for Customer Input....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            dict_csv_headers_input_spec = {
            "Hostname" : [],
            "IP Address" : [],
            "SSH Port" : [],
            "Username" : [],
            "Password" : [],
            "Maintenance Mode" : [],
            "OS Version" : [],
            "Compute Manager" : [],
            "vSphere Cluster" : [],
            "NSX Enabled" : [],
            "State" : [],
            "Error Details" : []
            }
            csv_headers_input_spec = pandas.DataFrame(dict_csv_headers_input_spec)
            csv_headers_input_spec.to_csv(f"./input_ssh_spec_{self._url[len('https://'):]}.csv", header=True, index=False)
        print()

        #DF headers for Assessment
        dict_csv_headers = {
            "Hostname" : [],
            "IP Address" : [],
            "OS Version" : [],
            "vSphere Cluster" : [],
            "Compute Manager" : [],            
            "NSX Enabled" : [],
            "NSX VIB Version" : [],
            "DFW Memory Consumption" : [],  
            "File System Usage" : [],          
            "NSX Connectivity" : [],
            "Agent Status" : [],
            "Maintenance Mode" : [],
            "State" : [],
            "Error Details" : []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_Transport_Hosts_{self._url[len('https://'):]}.csv", header=True, index=False)

        self.dict_esxi_vspherecluster_vcenter = {} #To store ESXi to vSphere cluster to vcenter mapping

        for each_tn in tqdm(self.list_all_tns, desc="Exporting DFW Data Plane Utilization Information....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            if each_tn.get("node_deployment_info", {}).get("resource_type") == "HostNode":
                ip_address = "\n".join(each_tn.get("node_deployment_info", {}).get("ip_addresses", []))
                os_version = each_tn.get("node_deployment_info", {}).get("os_type", "UNKNOWN") + " " + each_tn.get("node_deployment_info", {}).get("os_version", "UNKNOWN")
                compute_manager = each_tn.get("node_deployment_info", {}).get("managed_by_server", "UNKNOWN")

                each_tn_vsphere_collection_id = each_tn.get("node_deployment_info", {}).get("compute_collection_id", "MISSING")
                if ":" in each_tn_vsphere_collection_id:
                    vsphere_cluster_id = each_tn_vsphere_collection_id[each_tn_vsphere_collection_id.find(":") + len(":") : ]
                    vsphere_cluster = self.dict_compute_collections_id_name.get(vsphere_cluster_id, "MISSING")
                else:
                    vsphere_cluster = "MISSING"
                
                whether_nsx_enabled = "YES" if each_tn.get("node_id") in self.list_nsx_prepared_hosts else "NO"

                #Get TN State Info
                response = requests.get(self._url + f"/policy/api/v1/transport-nodes/{each_tn.get('id')}/state", headers=self.headers, cookies=self.cookie, verify=False)
                NsxHostTransportNode.api_counter += 1
                if response:
                    esxi_state = response.json().get("node_deployment_state", {}).get("state", "UNKNOWN")
                    esxi_state_message = "\n".join([each_warn_detail.get("failure_message", "UNKNOWN")  for each_warn_detail in response.json().get("node_deployment_state", {}).get("details", [])])
                else:
                    esxi_state = "UNKNOWN"
                    esxi_state_message = "UNKNOWN"

                #Get TN Status Info
                response = requests.get(self._url + f"/policy/api/v1/transport-nodes/{each_tn.get('id')}/status", headers=self.headers, cookies=self.cookie, verify=False)
                NsxHostTransportNode.api_counter += 1
                if response:
                    response_body = response.json()
                    agent_status = "\n".join([each_agent.get("name", "Unknown") + " | " + each_agent.get("status", "Unknown") for each_agent in response_body.get("agent_status", {}).get("agents", [])])
                    nsx_connectivity = "\n".join(["MGMT_CONNECTIVITY" + " | " + response_body.get("node_status", {}).get("mpa_connectivity_status", "UNKNOWN"), "CCP_CONNECTIVITY" + " | " + response_body.get("node_status", {}).get("lcp_connectivity_status", "UNKNOWN")])
                    nsx_vib_version = response_body.get("node_status", {}).get("software_version", "UNKNOWN")
                    dfw_mem_consumption = "\n".join([each_dfw_comp.get("name", "Unknown") + " | " + str(each_dfw_comp.get("usage_pct", "0")) + "%" for each_dfw_comp in response_body.get("node_status", {}).get("system_status", {}).get("dfw_heap_memory_usage", [])])
                    file_system_usage = "\n".join([each_file_system.get("file_system", "Unknown") + " | " + each_file_system.get("mount", "Unknown") + " | " + str((int(each_file_system.get("used", 0)) * 100) // int(each_file_system.get("total", 0))) + "%" for each_file_system in response_body.get("node_status", {}).get("system_status", {}).get("file_systems", [])])
                else:
                    nsx_vib_version = "UNKNOWN"
                    dfw_mem_consumption = "UNKNOWN"
                    nsx_connectivity = "UNKNOWN"
                    agent_status = "UNKNOWN"
                    file_system_usage = "UNKNOWN"

                #Append to SSH Input Spec
                dict_df_input_spec = {
                    "Hostname" : [each_tn.get("display_name", "UNKNOWN")],
                    "IP Address" : [ip_address],
                    "SSH Port" : ["CUSTOMER_INPUT"],
                    "Username" : ["root"],
                    "Password" : ["CUSTOMER_INPUT"],
                    "Maintenance Mode" : [each_tn.get("maintenance_mode", "UNKNOWN")],
                    "OS Version" : [os_version],
                    "Compute Manager" : [compute_manager],
                    "vSphere Cluster" : [vsphere_cluster],
                    "NSX Enabled" : [whether_nsx_enabled],
                    "State" : [esxi_state],
                    "Error Details" : [esxi_state_message]
                }
                df_input_spec = pandas.DataFrame(dict_df_input_spec)
                df_input_spec.to_csv(f"./input_ssh_spec_{self._url[len('https://'):]}.csv", header=False, index=False, mode="a")

                #Append to TN Export
                dict_csv_hosts = {
                    "Hostname" : [each_tn.get("display_name", "UNKNOWN")],
                    "IP Address" : [ip_address],
                    "OS Version" : [os_version],
                    "vSphere Cluster" : [vsphere_cluster],
                    "Compute Manager" : [compute_manager],            
                    "NSX Enabled" : [whether_nsx_enabled],
                    "NSX VIB Version" : [nsx_vib_version],
                    "DFW Memory Consumption" : [dfw_mem_consumption], 
                    "File System Usage" : [file_system_usage],           
                    "NSX Connectivity" : [nsx_connectivity],
                    "Agent Status" : [agent_status],
                    "Maintenance Mode" : [each_tn.get("maintenance_mode", "UNKNOWN")],
                    "State" : [esxi_state],
                    "Error Details" : [esxi_state_message]
                }
                df_csv_hosts = pandas.DataFrame(dict_csv_hosts)
                df_csv_hosts.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_Transport_Hosts_{self._url[len('https://'):]}.csv", header=False, index=False, mode="a")

                self.dict_esxi_vspherecluster_vcenter.update({
                    each_tn.get("display_name", "UNKNOWN") : [vsphere_cluster, compute_manager, whether_nsx_enabled] #Assuming that VMs on ESXi prepared with NSX are on NSX segments
                })
        print()
              