'''This module has methods related to GM NSX Security Groups '''
__version__ = 1.1
__author__ = "Harikrishnan T"

import requests, pandas, json
from tqdm import tqdm

class GmNsxSecurityGroup:
    api_counter = 0
    def __init__(self, url, headers, cookie, dict_domainsid_enforcement_points):
        self._url = url
        self.headers = headers
        self.cookie = cookie
        self.dict_domainsid_enforcement_points = dict_domainsid_enforcement_points

    def get_security_groups(self):
        '''Class method to list all the Security groups across all GM domains'''
        self.list_all_gm_groups = []
        self.dict_gm_groups_path_name = {}
        for each_domain_id in self.dict_domainsid_enforcement_points.keys():
            cursor_value = ""
            while True:
                response = requests.get(self._url + "/global-manager/api/v1/global-infra/domains/" + each_domain_id + "/groups", headers=self.headers, params={"cursor" : cursor_value}, cookies=self.cookie, verify=False)            
                GmNsxSecurityGroup.api_counter += 1
                if response:
                    response_body = response.json()
                    for each in response_body.get("results", []):
                        self.list_all_gm_groups.append(each)
                        self.dict_gm_groups_path_name.update(
                            {
                                each.get("path", "None") : each.get("display_name", "None")
                            }
                        )                    
                    cursor_value = response_body.get("cursor", "")
                    if not cursor_value:
                        break
                else: 
                    dict_skipped_settings = {
                        "Object" : ["Global Groups API"],
                        "Name" : ["Global Groups"],
                        "ID" : ["/global-manager/api/v1/global-infra/domains/" + each_domain_id + "/groups"],
                        "Setting" : ["Enumarate API response"],
                        "Json_body" : [json.dumps(response.json(), indent=4)]
                    }        
                    df_skipped_settings = pandas.DataFrame(dict_skipped_settings)
                    df_skipped_settings.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
                    print('\n' + '\033[33m' + f"WARNING: API call to '/global-manager/api/v1/global-infra/domains/{each_domain_id}/groups' returned {response.status_code}" + '\033[0m' + "\n")
                    break

    def compare_nsx_version(self, current_nsx_version):
        nsx_base_version = "4.2"
        list_nsx_base_version = nsx_base_version.split(".")
        list_nsx_current_version = current_nsx_version.split(".")
        obj_max_value = max(len(list_nsx_base_version), len(list_nsx_current_version))
        list_nsx_base_version.extend([0] * (obj_max_value - len(list_nsx_base_version)))
        list_nsx_current_version.extend([0] * (obj_max_value - len(list_nsx_current_version)))
        for idx in range(obj_max_value):
            if int(list_nsx_base_version[idx]) > int(list_nsx_current_version[idx]):
                self.nsx_version_flag = "PRE_NSX_4.2"
                return
            elif int(list_nsx_base_version[idx]) < int(list_nsx_current_version[idx]):
                self.nsx_version_flag = "NSX_4.2_ABOVE"
                return
        self.nsx_version_flag = "NSX_4.2_ABOVE"
        return        
   
    def export_security_groups(self):         
        dict_csv_headers = {
                "Name" : [],
                "Path" : [],
                "Region" : [],
                "Member-Types" : [],
                "DVPG" : [],
                "DV Ports" : [],
                "IP Addresses" : [],
                "Virtual Machines" : [],
                "Segments" : [],
                "Segment Ports" : [],
                "VIFs Count" : [],
                "Effective Member Count" : [],
                "Has Dynamic Membership" : [],
                "Parent Groups" : [],
                "Parent Groups (with Incorrect Span)" : [],
                "Related DFW Rules" : [],
                "Other Related In-Use Areas" : [],
                "Tags defining membership" : []
        }
        
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_groups_{self._url[len('https://'):]}.csv", header=True, index=False)

        self.list_global_groups_path_ip_based = [] #Get IP based groups for flagging in Security policies
        
        for each in tqdm(self.list_all_gm_groups, desc="Exporting vDefend Global Security Groups....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            group_domain_id = each.get("path", "")[each.get("path", "").find("/global-infra/domains/") + len("/global-infra/domains/") : each.get("path", "").find("/groups/")]
            
            #Evaluate member-types
            response = requests.get(self._url + "/global-manager/api/v1" + each.get("path", "NONE") + "/member-types", headers=self.headers, cookies=self.cookie, verify=False)
            GmNsxSecurityGroup.api_counter += 1
            if response:
                data1 = response.json().get("results", "NONE") #Returns list of items
                if data1 == ["IPAddress"]:
                    self.list_global_groups_path_ip_based.append(each.get("path", "None"))
            else:
                data1 = ["UNKNOWN"]

            #Evaluate DvPortGroups members
            dict_data2 = {}
            for each_enf_point in self.dict_domainsid_enforcement_points.get(group_domain_id): 
                site_id = each_enf_point[each_enf_point.find("/global-infra/sites/") + len("/global-infra/sites/") : each_enf_point.find("/enforcement-points/")]
                response = requests.get(self._url + "/global-manager/api/v1" + each.get("path", "NONE") + "/members/dvpg", params={"enforcement_point_path" : each_enf_point}, headers=self.headers, cookies=self.cookie, verify=False)
                GmNsxSecurityGroup.api_counter += 1
                data2 = []
                if response:
                    for each_dvpg in response.json().get("results", []):
                        data2.append(each_dvpg.get("display_name", "NONE"))
                    dict_data2.update({
                        site_id : data2
                    })
                else:
                    dict_data2.update({
                        site_id : data2
                    })
            
            #Evaluate DvPorts members
            dict_data3 = {}
            for each_enf_point in self.dict_domainsid_enforcement_points.get(group_domain_id): 
                site_id = each_enf_point[each_enf_point.find("/global-infra/sites/") + len("/global-infra/sites/") : each_enf_point.find("/enforcement-points/")]
                response = requests.get(self._url + "/global-manager/api/v1" + each.get("path", "NONE") + "/members/dvports", params={"enforcement_point_path" : each_enf_point}, headers=self.headers, cookies=self.cookie, verify=False)
                GmNsxSecurityGroup.api_counter += 1
                data3 = []
                if response:
                    for each_dvport in response.json().get("results", []):
                        data3.append(each_dvport.get("display_name", "NONE"))
                    dict_data3.update({
                        site_id : data3
                    })
                else:
                    dict_data3.update({
                        site_id : data3
                    })

            #Evaluate IP Address members
            dict_data4 = {}
            for each_enf_point in self.dict_domainsid_enforcement_points.get(group_domain_id): 
                site_id = each_enf_point[each_enf_point.find("/global-infra/sites/") + len("/global-infra/sites/") : each_enf_point.find("/enforcement-points/")]
                response = requests.get(self._url + "/global-manager/api/v1" + each.get("path", "NONE") + "/members/ip-addresses", params={"enforcement_point_path" : each_enf_point}, headers=self.headers, cookies=self.cookie, verify=False)
                GmNsxSecurityGroup.api_counter += 1
                if response:
                    data4 = response.json().get("results", "NONE") #Returns list of items
                    dict_data4.update({
                        site_id : data4
                    })
                else:
                    dict_data4.update({
                        site_id : data4
                    })

            #Evaluate Virtualmachine members
            dict_data5 = {}
            for each_enf_point in self.dict_domainsid_enforcement_points.get(group_domain_id): 
                site_id = each_enf_point[each_enf_point.find("/global-infra/sites/") + len("/global-infra/sites/") : each_enf_point.find("/enforcement-points/")]
                response = requests.get(self._url + "/global-manager/api/v1" + each.get("path", "NONE") + "/members/virtual-machines", params={"enforcement_point_path" : each_enf_point}, headers=self.headers, cookies=self.cookie, verify=False)
                GmNsxSecurityGroup.api_counter += 1
                data5 = []
                if response:
                    for each_vm in response.json().get("results", []):
                        data5.append(each_vm.get("display_name", "NONE"))
                    dict_data5.update({
                        site_id : data5
                    })
                else:
                    dict_data5.update({
                        site_id : data5
                    })

            #Evaluate Segments members
            dict_data6 = {}
            for each_enf_point in self.dict_domainsid_enforcement_points.get(group_domain_id): 
                site_id = each_enf_point[each_enf_point.find("/global-infra/sites/") + len("/global-infra/sites/") : each_enf_point.find("/enforcement-points/")]
                response = requests.get(self._url + "/global-manager/api/v1" + each.get("path", "NONE") + "/members/segments", params={"enforcement_point_path" : each_enf_point}, headers=self.headers, cookies=self.cookie, verify=False)
                GmNsxSecurityGroup.api_counter += 1
                data6 = []
                if response:
                    for each_segment in response.json().get("results", []):
                        data6.append(each_segment.get("display_name", "NONE"))
                    dict_data6.update({
                        site_id : data6
                    })
                else:
                    dict_data6.update({
                        site_id : data6
                    })

            #Evaluate Segment Port members
            dict_data7 = {}
            for each_enf_point in self.dict_domainsid_enforcement_points.get(group_domain_id): 
                site_id = each_enf_point[each_enf_point.find("/global-infra/sites/") + len("/global-infra/sites/") : each_enf_point.find("/enforcement-points/")]
                response = requests.get(self._url + "/global-manager/api/v1" + each.get("path", "NONE") + "/members/segment-ports", params={"enforcement_point_path" : each_enf_point}, headers=self.headers, cookies=self.cookie, verify=False)
                GmNsxSecurityGroup.api_counter += 1
                data7 = []
                if response:
                    for each_segmentport in response.json().get("results", []):
                        data7.append(each_segmentport.get("display_name", "NONE"))
                    dict_data7.update({
                        site_id : data7
                    })
                else:
                    dict_data7.update({
                        site_id : data7
                    })

            #Evaluate VIFs
            dict_data8 = {}
            for each_enf_point in self.dict_domainsid_enforcement_points.get(group_domain_id): 
                site_id = each_enf_point[each_enf_point.find("/global-infra/sites/") + len("/global-infra/sites/") : each_enf_point.find("/enforcement-points/")]
                response = requests.get(self._url + "/global-manager/api/v1" + each.get("path", "NONE") + "/members/vifs", params={"enforcement_point_path" : each_enf_point}, headers=self.headers, cookies=self.cookie, verify=False)
                GmNsxSecurityGroup.api_counter += 1
                if response:
                    vifs_count = response.json().get("result_count", "UNKNOWN")
                    dict_data8.update({
                        site_id : vifs_count
                    })
                else:
                    dict_data8.update({
                        site_id : 0
                    })

            #Compute effective members
            if self.nsx_version_flag == "PRE_NSX_4.2":
                len_all_dvpg = len([each_item for each_list in dict_data2.values() for each_item in each_list])
                len_all_dvports = len([each_item for each_list in dict_data3.values() for each_item in each_list])
                len_all_ipaddress = len([each_item for each_list in dict_data4.values() for each_item in each_list])
                len_all_vms = len([each_item for each_list in dict_data5.values() for each_item in each_list])
                len_all_segments = len([each_item for each_list in dict_data6.values() for each_item in each_list])
                len_all_seg_ports = len([each_item for each_list in dict_data7.values() for each_item in each_list])
                len_all_vifs = sum([int(each) for each in dict_data8.values()])
                len_all_mac = len_all_ipaddress
                effective_member_count = len_all_dvpg + len_all_dvports + len_all_ipaddress + len_all_vms + len_all_segments + len_all_seg_ports + len_all_vifs + len_all_mac
            elif self.nsx_version_flag == "NSX_4.2_ABOVE":
                len_all_ipaddress = len([each_item for each_list in dict_data4.values() for each_item in each_list])
                effective_member_count = len_all_ipaddress

            #Get Tags used to define membership inside the group
            response = requests.get(self._url + "/global-manager/api/v1" + each.get("path", "NONE") + "/tags", headers=self.headers, cookies=self.cookie, verify=False)
            GmNsxSecurityGroup.api_counter += 1
            if response:
                tag_string = json.dumps(response.json().get("results", []), indent=4)
            else:
                tag_string = {}

            #Get Parent groups where this specific group is a member of
            dict_data9 = {} #This will capture parents that are avaiable in the enforcement points as the entity
            for each_enf_point in self.dict_domainsid_enforcement_points.get(group_domain_id): 
                site_id = each_enf_point[each_enf_point.find("/global-infra/sites/") + len("/global-infra/sites/") : each_enf_point.find("/enforcement-points/")]
                response = requests.get(self._url + "/global-manager/api/v1/global-infra/group-associations", headers=self.headers, params={"intent_path" : each.get("path", ""), "enforcement_point_path" : each_enf_point}, cookies=self.cookie, verify=False)
                GmNsxSecurityGroup.api_counter += 1
                data9 = []
                if response:
                    for each_parent in response.json().get("results", []):
                        data9.append(each_parent.get("target_display_name", "UNKNOWN"))
                    dict_data9.update({
                        site_id : data9
                    }) 
                else:
                    dict_data9.update({
                        site_id : data9
                    })

            dict_data10 = {} #This will capture parents that are avaiable in other enforcement points outside of entity's span
            for each_global_enf_point in self.dict_domainsid_enforcement_points.get("default"): 
                if each_global_enf_point not in self.dict_domainsid_enforcement_points.get(group_domain_id):
                    site_id = each_global_enf_point[each_global_enf_point.find("/global-infra/sites/") + len("/global-infra/sites/") : each_global_enf_point.find("/enforcement-points/")]
                    response = requests.get(self._url + "/global-manager/api/v1/global-infra/group-associations", headers=self.headers, params={"intent_path" : each.get("path", ""), "enforcement_point_path" : each_global_enf_point}, cookies=self.cookie, verify=False)
                    GmNsxSecurityGroup.api_counter += 1
                    data10 = []
                    if response:
                        for each_parent in response.json().get("results", []):
                            data10.append(each_parent.get("target_display_name", "UNKNOWN"))
                        dict_data10.update({
                            site_id : data10
                        }) 
                    else:
                        dict_data10.update({
                            site_id : data10
                        })                       
            
            #Evaluate if dynamic criteria is present?
            response = requests.get(self._url + "/global-manager/api/v1" + each.get("path", "NONE"), headers=self.headers, cookies=self.cookie, verify=False)
            GmNsxSecurityGroup.api_counter += 1
            is_dynamic = "No"
            if response:
                for each_criteria in response.json().get("expression", []):
                    if "operator" in each_criteria.keys():
                        is_dynamic = "Yes"
                    for each_sub_expression in each_criteria.get("expressions", []):
                        if "operator" in each_sub_expression.keys():
                            is_dynamic = "Yes"
            
            #Get "Where Used" information of the group
            post_body = {
                "primary": {
                    "resource_type": "Group",
                    "filters": [
                    {
                        "field_names": "path",
                        "value": f"\"{each.get('path')}\"",
                        "case_sensitive": "true"
                    }
                    ]
                },
                "related": [
                    {
                    "resource_type": "Rule",
                    "join_condition": "source_groups:path",
                    "alias": "SrcDfwRules"
                    },
                    {
                    "resource_type": "SecurityPolicy OR GatewayPolicy",
                    "join_condition": "path:$0.parent_path",
                    "alias": "SrcDfwSections"
                    },
                    {
                    "resource_type": "Rule",
                    "join_condition": "destination_groups:path",
                    "alias": "DestDfwRules"
                    },
                    {
                    "resource_type": "SecurityPolicy OR GatewayPolicy",
                    "join_condition": "path:$2.parent_path",
                    "alias": "DestDfwSections"
                    },
                    {
                    "resource_type": "PortMirroringInstance",
                    "join_condition": "parent_path:path",
                    "alias": "srcPortMirror"
                    },
                    {
                    "resource_type": "PortMirroringInstance",
                    "join_condition": "destination_group:path",
                    "alias": "destPortMirror"
                    },
                    {
                    "resource_type": "PortMirroringProfile",
                    "join_condition": "destination_group:path",
                    "alias": "destPortMirrorProfile"
                    },
                    {
                    "resource_type": "GroupMonitoringProfileBindingMap",
                    "join_condition": "parent_path:path",
                    "alias": "groupMonitoringProfileBindingMap"
                    },
                    {
                    "resource_type": "PortMirroringProfile",
                    "join_condition": "path:$7.port_mirroring_profile_path",
                    "alias": "srcPortMirrorProfile"
                    },
                    {
                    "resource_type": "IPFIXL2Profile",
                    "join_condition": "path:$7.ipfix_l2_profile_path",
                    "alias": "AppliedToIPFIXL2Profile"
                    },
                    {
                    "resource_type": "Rule",
                    "join_condition": "scope:path",
                    "alias": "DfwRuleAppliedTo"
                    },
                    {
                    "resource_type": "SecurityPolicy",
                    "join_condition": "path:$10.parent_path",
                    "alias": "DfwAppliedToSections"
                    },
                    {
                    "resource_type": "Group",
                    "join_condition": "expression.paths:path",
                    "alias": "ParentGroups",
                    "included_fields": "expression,path,display_name,resource_type,parent_path"
                    },
                    {
                    "resource_type": "SecurityPolicy",
                    "join_condition": "scope:path",
                    "alias": "SecurityPolicyAppliedToSection"
                    },
                    {
                    "resource_type": "PolicyExcludeList",
                    "join_condition": "members:path",
                    "alias": "ExclusionList"
                    },
                    {
                    "resource_type": "IdsRule",
                    "join_condition": "source_groups:path",
                    "alias": "SrcIdsRules"
                    },
                    {
                    "resource_type": "IdsRule",
                    "join_condition": "destination_groups:path",
                    "alias": "DestIdsRules"
                    },
                    {
                    "resource_type": "IdsSecurityPolicy",
                    "join_condition": "path:$15.parent_path",
                    "alias": "SrcIdsSections"
                    },
                    {
                    "resource_type": "IdsSecurityPolicy",
                    "join_condition": "path:$16.parent_path",
                    "alias": "DestIdsSections"
                    },
                    {
                    "resource_type": "IdsRule",
                    "join_condition": "scope:path",
                    "alias": "IdsRuleAppliedTo"
                    },
                    {
                    "resource_type": "IdsSecurityPolicy",
                    "join_condition": "path:$19.parent_path",
                    "alias": "IdsAppliedToSections"
                    },
                    {
                    "resource_type": "Group",
                    "join_condition": "expression.exclude.path_expression.paths:path",
                    "alias": "ParentMaliciousIPGroups",
                    "included_fields": "expression,path,display_name,resource_type,parent_path"
                    },
                    {
                    "resource_type": "SharedResource",
                    "join_condition": "resource_objects.resource_path:path",
                    "alias": "SharedResource"
                    },
                    {
                    "resource_type": "Share",
                    "join_condition": "path:$22.parent_path",
                    "alias": "Share"
                    },
                    {
                    "resource_type": "IdsGatewayPolicy",
                    "join_condition": "path:$15.parent_path",
                    "alias": "SrcIdpsGatewaySections",
                    "included_fields": "path,parent_path,display_name,id,resource_type"
                    },
                    {
                    "resource_type": "IdsGatewayPolicy",
                    "join_condition": "path:$16.parent_path",
                    "alias": "DestIdpsGatewaySections",
                    "included_fields": "path,parent_path,display_name,id,resource_type"
                    }
                ],
                "context": "projects:ALL"
                }   
            response = requests.post(self._url + "/global-manager/api/v1/search/aggregate", headers=self.headers, json=post_body, cookies=self.cookie, verify=False)
            GmNsxSecurityGroup.api_counter += 1
            list_related_dfw_rules = []
            list_other_related = []
            if response:
                try:
                    response_body_related = response.json().get("results", [{}])[0].get("related", [])
                    for item in response_body_related:
                        if item.get("alias", "") == "SrcDfwRules":
                            for each_SrcDfwRule in item.get("results", []):
                                if "gateway-policies" in each_SrcDfwRule.get("path"):
                                    if "GFW | SRC_GRP" + " | RuleID: " + str(each_SrcDfwRule.get("rule_id", "NONE")) + " | " + each_SrcDfwRule.get("display_name", "NONE") not in list_related_dfw_rules:
                                        list_related_dfw_rules.append("GFW | SRC_GRP" + " | RuleID: " + str(each_SrcDfwRule.get("rule_id", "NONE")) + " | " + each_SrcDfwRule.get("display_name", "NONE"))
                                if "security-policies" in each_SrcDfwRule.get("path"):
                                    if "DFW | SRC_GRP" + " | RuleID: " + str(each_SrcDfwRule.get("rule_id", "NONE")) + " | " + each_SrcDfwRule.get("display_name", "NONE") not in list_related_dfw_rules:
                                        list_related_dfw_rules.append("DFW | SRC_GRP" + " | RuleID: " + str(each_SrcDfwRule.get("rule_id", "NONE")) + " | " + each_SrcDfwRule.get("display_name", "NONE"))
                        
                        if item.get("alias", "") == "DestDfwRules":
                            for each_DestDfwRule in item.get("results", []):
                                if "gateway-policies" in each_DestDfwRule.get("path"):
                                    if "GFW | DST_GRP" + " | RuleID: " + str(each_DestDfwRule.get("rule_id", "NONE")) + " | " + each_DestDfwRule.get("display_name", "NONE") not in list_related_dfw_rules:
                                        list_related_dfw_rules.append("GFW | DST_GRP" + " | RuleID: " + str(each_DestDfwRule.get("rule_id", "NONE")) + " | " + each_DestDfwRule.get("display_name", "NONE"))
                                if "security-policies" in each_DestDfwRule.get("path"):
                                    if "DFW | DST_GRP" + " | RuleID: " + str(each_DestDfwRule.get("rule_id", "NONE")) + " | " + each_DestDfwRule.get("display_name", "NONE") not in list_related_dfw_rules:
                                        list_related_dfw_rules.append("DFW | DST_GRP" + " | RuleID: " + str(each_DestDfwRule.get("rule_id", "NONE")) + " | " + each_DestDfwRule.get("display_name", "NONE"))
                        
                        if item.get("alias", "") == "DfwRuleAppliedTo":
                            for each_DfwRuleAppliedTo in item.get("results", []):
                                if "DFW | RULE_APPLIED_TO" + " | RuleID: " + str(each_DfwRuleAppliedTo.get("rule_id", "NONE")) + " | " + each_DfwRuleAppliedTo.get("display_name", "NONE") not in list_related_dfw_rules:
                                    list_related_dfw_rules.append("DFW | RULE_APPLIED_TO" + " | RuleID: " + str(each_DfwRuleAppliedTo.get("rule_id", "NONE")) + " | " + each_DfwRuleAppliedTo.get("display_name", "NONE"))
                        
                        if item.get("alias", "") == "SecurityPolicyAppliedToSection":
                            for each_SecurityPolicyAppliedToSection in item.get("results", []):
                                if "DFW | SEC_POLICY_APPLIED_TO" + " | " + each_SecurityPolicyAppliedToSection.get("display_name", "NONE") not in list_related_dfw_rules:
                                    list_related_dfw_rules.append("DFW | SEC_POLICY_APPLIED_TO" + " | " + each_SecurityPolicyAppliedToSection.get("display_name", "NONE")) 
                
                        #Checking other dependent areas
                        list_match_points = ['srcPortMirror', 'destPortMirror', 'destPortMirrorProfile', 'groupMonitoringProfileBindingMap', 'srcPortMirrorProfile', 'AppliedToIPFIXL2Profile', 'ParentGroups', 'ExclusionList', 'SrcIdsRules', 'DestIdsRules', 'SrcIdsSections', 'DestIdsSections', 'IdsRuleAppliedTo', 'IdsAppliedToSections', 'ParentMaliciousIPGroups', 'SharedResource', 'Share', 'SrcIdpsGatewaySections', 'DestIdpsGatewaySections']
                        for each_match_point in list_match_points:
                            if item.get("alias", "") == each_match_point:
                                if item.get("result_count"):
                                    list_other_related.append(each_match_point)               
                
                except:
                    list_related_dfw_rules = ["FLAGGED_ITEM, See skipped settings sheet for more information"]
                    list_other_related = ["FLAGGED_ITEM, See skipped settings sheet for more information"]
                    dict_data_skipped_csv = {
                        "Object" : ["Security Group (Global)"],
                        "Name" : [each.get("display_name", "None")],
                        "ID" : [each.get("id", "None")],
                        "Setting" : ["Where Used Information"],
                        "Json_body" : [json.dumps(response.json(), indent=4)]
                    }        
                    df_dict_data_skipped_csv = pandas.DataFrame(dict_data_skipped_csv)
                    df_dict_data_skipped_csv.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, index=False, mode="a")               
            list_related_dfw_rules_to_str = "\n".join(list_related_dfw_rules)
            list_other_related_to_str = "\n".join(list_other_related)

            dict_df = {
                "Name" : [each.get("display_name", "NONE")],
                "Path": [each.get("path", "NONE")],
                "Region" : [group_domain_id],
                "Member-Types" : ["\n".join(data1)],
                "DVPG" : [json.dumps(dict_data2, indent=4).strip("{}")],
                "DV Ports" : [json.dumps(dict_data3, indent=4).strip("{}")],
                "IP Addresses" : [json.dumps(dict_data4, indent=4).strip("{}")],
                "Virtual Machines" : [json.dumps(dict_data5, indent=4).strip("{}")],
                "Segments" : [json.dumps(dict_data6, indent=4).strip("{}")],
                "Segment Ports" : [json.dumps(dict_data7, indent=4).strip("{}")],
                "VIFs Count" : [json.dumps(dict_data8, indent=4).strip("{}")],
                "Effective Member Count" : [effective_member_count],
                "Has Dynamic Membership" : [is_dynamic],
                "Parent Groups" : [json.dumps(dict_data9, indent=4).strip("{}")],
                "Parent Groups (with Incorrect Span)" : [json.dumps(dict_data10, indent=4).strip("{}")],
                "Related DFW Rules" : [list_related_dfw_rules_to_str],
                "Other Related In-Use Areas" : [list_other_related_to_str],
                "Tags defining membership" : [tag_string]
                }   
            df = pandas.DataFrame(dict_df)
            df.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_groups_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
        print()