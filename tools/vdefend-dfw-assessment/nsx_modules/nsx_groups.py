'''This module has methods related to NSX Security Groups '''
__version__ = 1.1
__author__ = "Harikrishnan T"

import requests
import pandas
import json
from tqdm import tqdm


class NsxSecurityGroup:
    api_counter = 0

    def __init__(self, url, headers, cookie):
        self._url = url
        self.headers = headers
        self.cookie = cookie

    def get_security_groups(self):
        '''Class method to list all the Security groups in the default space'''
        self.list_all_groups = []
        self.dict_groups_path_name = {}
        cursor_value = ""
        while True:
            response = requests.get(self._url + "/policy/api/v1/infra/domains/default/groups",
                                    headers=self.headers, params={"cursor": cursor_value}, cookies=self.cookie, verify=False)
            NsxSecurityGroup.api_counter += 1
            if response:
                response_body = response.json()
                for each in response_body.get("results", []):
                    self.list_all_groups.append(each)
                    self.dict_groups_path_name.update(
                        {
                            each.get("path", "None"): each.get("display_name", "None")
                        }
                    )

                cursor_value = response_body.get("cursor", "")
                if not cursor_value:
                    break
            else:
                dict_skipped_settings = {
                    "Object": ["NSX Groups API"],
                    "Name": ["Local Groups"],
                    "ID": ["/policy/api/v1/infra/domains/default/groups"],
                    "Setting": ["Enumarate API response"],
                    "Json_body": [json.dumps(response.json(), indent=4)]
                }
                df_skipped_settings = pandas.DataFrame(dict_skipped_settings)
                df_skipped_settings.to_csv(
                    f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
                print(
                    '\n' + '\033[33m' + f"WARNING: API call to '/policy/api/v1/infra/domains/default/groups' returned {response.status_code}" + '\033[0m' + "\n")
                break

    def get_global_security_groups(self, dict_domain_id_name):
        '''Class method to list all the Security groups across all GM domains'''
        self.list_all_gm_groups = []
        self.dict_gm_groups_path_name = {}
        for each_domain_id in dict_domain_id_name.keys():
            cursor_value = ""
            while True:
                response = requests.get(self._url + "/policy/api/v1/global-infra/domains/" + each_domain_id + "/groups",
                                        headers=self.headers, params={"cursor": cursor_value}, cookies=self.cookie, verify=False)
                NsxSecurityGroup.api_counter += 1
                if response:
                    response_body = response.json()
                    for each in response_body.get("results", []):
                        self.list_all_gm_groups.append(each)
                        self.dict_gm_groups_path_name.update(
                            {
                                each.get("path", "None"): each.get("display_name", "None")
                            }
                        )

                    cursor_value = response_body.get("cursor", "")
                    if not cursor_value:
                        break
                else:
                    dict_skipped_settings = {
                        "Object": ["NSX Global Groups API"],
                        "Name": ["Global Groups"],
                        "ID": ["/policy/api/v1/global-infra/domains/" + each_domain_id + "/groups"],
                        "Setting": ["Enumarate API response"],
                        "Json_body": [json.dumps(response.json(), indent=4)]
                    }
                    df_skipped_settings = pandas.DataFrame(
                        dict_skipped_settings)
                    df_skipped_settings.to_csv(
                        f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
                    print(
                        '\n' + '\033[33m' + f"WARNING: API call to '/policy/api/v1/global-infra/domains/{each_domain_id}/groups' returned {response.status_code}" + '\033[0m' + "\n")
                    break

    def compare_nsx_version(self, current_nsx_version):
        nsx_base_version = "4.2"
        list_nsx_base_version = nsx_base_version.split(".")
        list_nsx_current_version = current_nsx_version.split(".")
        obj_max_value = max(len(list_nsx_base_version),
                            len(list_nsx_current_version))
        list_nsx_base_version.extend(
            [0] * (obj_max_value - len(list_nsx_base_version)))
        list_nsx_current_version.extend(
            [0] * (obj_max_value - len(list_nsx_current_version)))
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
        """
        Export detailed information about all security groups.

        This method retrieves comprehensive information about each security group including:
        - Member types and effective members
        - Dynamic membership criteria
        - Where-used information (DFW/GFW rules, IDPS, etc.)

        The method has been optimized to reduce API calls by:
        - Fetching group details in the initial get_security_groups call
        - Using aggregate search API for where-used information
        """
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
            "VIFs Count": [],
            "Effective Member Count": [],
            "Has Dynamic Membership": [],
            "Parent Groups": [],
            "Related DFW Rules": [],
            "Related IDPS / MPS Rules": [],
            "Other Related In-Use Areas": [],
            "Tags defining membership": []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(
            f"./Artifacts_{self._url[len('https://'):]}/vDefend_groups_{self._url[len('https://'):]}.csv", header=True, index=False)

        # Get IP based groups for flagging in security policies
        self.list_groups_path_ip_based = []

        # Get local group's extended information
        for each in tqdm(self.list_all_groups, desc="Exporting vDefend Security Groups....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            # Evaluate member-types
            response = requests.get(self._url + "/policy/api/v1/infra/domains/default/groups/" + each.get(
                "id") + "/member-types", headers=self.headers, cookies=self.cookie, verify=False)
            NsxSecurityGroup.api_counter += 1
            if response:
                data1 = response.json().get("results", "NONE")  # Returns list of items
                data1_to_str = "\n".join(data1)
                if data1 == ["IPAddress"]:
                    self.list_groups_path_ip_based.append(
                        each.get("path", "None"))
            else:
                data1 = ["UNKNOWN"]
                data1_to_str = "\n".join(data1)

            # Evaluate DvPortGroups members
            response = requests.get(self._url + "/policy/api/v1/infra/domains/default/groups/" + each.get(
                "id") + "/members/dvpg", headers=self.headers, cookies=self.cookie, verify=False)
            NsxSecurityGroup.api_counter += 1
            data2 = []
            if response:
                for each_dvpg in response.json().get("results", []):
                    data2.append(each_dvpg.get("display_name", "NONE"))
                data2_to_str = "\n".join(data2)
            else:
                data2 = ["UNKNOWN"]
                data2_to_str = "\n".join(data2)

            # Evaluate DvPorts members
            response = requests.get(self._url + "/policy/api/v1/infra/domains/default/groups/" + each.get(
                "id") + "/members/dvports", headers=self.headers, cookies=self.cookie, verify=False)
            NsxSecurityGroup.api_counter += 1
            data3 = []
            if response:
                for each_dvport in response.json().get("results", []):
                    data3.append(each_dvport.get("display_name", "NONE"))
                data3_to_str = "\n".join(data3)
            else:
                data3 = ["UNKNOWN"]
                data3_to_str = "\n".join(data3)

            # Evaluate IP Address members
            response = requests.get(self._url + "/policy/api/v1/infra/domains/default/groups/" + each.get(
                "id") + "/members/ip-addresses", headers=self.headers, cookies=self.cookie, verify=False)
            NsxSecurityGroup.api_counter += 1
            if response:
                data4 = response.json().get("results", "NONE")  # Returns list of items
                data4_to_str = "\n".join(data4)
            else:
                data4 = ["UNKNOWN"]
                data4_to_str = "\n".join(data4)

            # Evaluate Virtualmachine members
            response = requests.get(self._url + "/policy/api/v1/infra/domains/default/groups/" + each.get(
                "id") + "/members/virtual-machines", headers=self.headers, cookies=self.cookie, verify=False)
            NsxSecurityGroup.api_counter += 1
            data5 = []
            if response:
                for each_vm in response.json().get("results", []):
                    data5.append(each_vm.get("display_name", "NONE"))
                data5_to_str = "\n".join(data5)
            else:
                data5 = ["UNKNOWN"]
                data5_to_str = "\n".join(data5)

            # Evaluate Segments members
            response = requests.get(self._url + "/policy/api/v1/infra/domains/default/groups/" + each.get(
                "id") + "/members/segments", headers=self.headers, cookies=self.cookie, verify=False)
            NsxSecurityGroup.api_counter += 1
            data6 = []
            if response:
                for each_segment in response.json().get("results", []):
                    data6.append(each_segment.get("display_name", "NONE"))
                data6_to_str = "\n".join(data6)
            else:
                data6 = ["UNKNOWN"]
                data6_to_str = "\n".join(data6)

            # Evaluate Segment Port members
            response = requests.get(self._url + "/policy/api/v1/infra/domains/default/groups/" + each.get(
                "id") + "/members/segment-ports", headers=self.headers, cookies=self.cookie, verify=False)
            NsxSecurityGroup.api_counter += 1
            data7 = []
            if response:
                for each_segmentport in response.json().get("results", []):
                    data7.append(each_segmentport.get("display_name", "NONE"))
                data7_to_str = "\n".join(data7)
            else:
                data7 = ["UNKNOWN"]
                data7_to_str = "\n".join(data7)

            # Evaluate VIFs
            response = requests.get(self._url + "/policy/api/v1/infra/domains/default/groups/" + each.get(
                "id") + "/members/vifs", headers=self.headers, cookies=self.cookie, verify=False)
            NsxSecurityGroup.api_counter += 1
            if response:
                vifs_count = int(response.json().get("result_count", 0))
            else:
                vifs_count = 0

            # Compute effective members
            if hasattr(self, 'nsx_version_flag'):
                if self.nsx_version_flag == "PRE_NSX_4.2":
                    effective_member_count = len(
                        data2) + len(data3) * 2 + len(data4) + len(data5) + len(data6) + len(data7) + vifs_count
                elif self.nsx_version_flag == "NSX_4.2_ABOVE":
                    effective_member_count = len(data4)
                else:
                    effective_member_count = len(data4)
            else:
                # Default to NSX 4.2+ behavior if version flag not set
                effective_member_count = len(data4)

            # Get Tags used to define membership inside the group
            response = requests.get(self._url + "/policy/api/v1/infra/domains/default/groups/" + each.get(
                "id") + "/tags", headers=self.headers, cookies=self.cookie, verify=False)
            NsxSecurityGroup.api_counter += 1
            if response:
                tag_string = json.dumps(
                    response.json().get("results", []), indent=4)
            else:
                tag_string = {}

            # Get Parent groups where this specific group is a member of
            response = requests.get(self._url + "/policy/api/v1/infra/group-associations", headers=self.headers,
                                    params={"intent_path": each.get("path", "")}, cookies=self.cookie, verify=False)
            NsxSecurityGroup.api_counter += 1
            data8 = []
            if response:
                for each_parent in response.json().get("results", []):
                    data8.append(each_parent.get(
                        "target_display_name", "UNKNOWN"))
                data8_to_str = "\n".join(data8)
            else:
                data8 = ["UNKNOWN"]
                data8_to_str = "\n".join(data8)

            # Evaluate if dynamic criteria is present?
            response = requests.get(self._url + "/policy/api/v1/infra/domains/default/groups/" +
                                    each.get("id"), headers=self.headers, cookies=self.cookie, verify=False)
            NsxSecurityGroup.api_counter += 1
            is_dynamic = "No"
            if response:
                for each_criteria in response.json().get("expression", []):
                    if "operator" in each_criteria.keys():
                        is_dynamic = "Yes"
                    for each_sub_expression in each_criteria.get("expressions", []):
                        if "operator" in each_sub_expression.keys():
                            is_dynamic = "Yes"

            # Get "Where Used" information of the group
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
                    },
                    {
                        "resource_type": "RedirectionRule",
                        "join_condition": "source_groups:path",
                        "alias": "SrcRedirectionRules"
                    },
                    {
                        "resource_type": "RedirectionPolicy",
                        "join_condition": "path:$26.parent_path",
                        "alias": "SrcRedirectionSections"
                    },
                    {
                        "resource_type": "RedirectionRule",
                        "join_condition": "destination_groups:path",
                        "alias": "DestRedirectionRules"
                    },
                    {
                        "resource_type": "RedirectionPolicy",
                        "join_condition": "path:$28.parent_path",
                        "alias": "DestRedirectionSections"
                    },
                    {
                        "resource_type": "EndpointRule",
                        "join_condition": "groups:path",
                        "alias": "EndpointRules"
                    },
                    {
                        "resource_type": "EndpointPolicy",
                        "join_condition": "path:$30.parent_path",
                        "alias": "EndpointSections"
                    },
                    {
                        "resource_type": "PolicyLbPoolAccess",
                        "join_condition": "parent_path:path",
                        "alias": "poolaccess"
                    },
                    {
                        "resource_type": "PolicyLbRule",
                        "join_condition": "parent_path:$32.path",
                        "alias": "lbrules"
                    },
                    {
                        "resource_type": "TcpPolicyLbVirtualServer OR UdpPolicyLbVirtualServer OR HttpPolicyLbVirtualServer OR HttpsPolicyLbVirtualServer OR CustomPolicyLbVirtualServer",
                        "join_condition": "path:$27.lb_virtual_server",
                        "alias": "lbservers"
                    },
                    {
                        "resource_type": "RedirectionCommunicationEntry",
                        "join_condition": "source_groups:path",
                        "alias": "srcSICommEntries"
                    },
                    {
                        "resource_type": "RedirectionCommunicationMap",
                        "join_condition": "path:$35.parent_path",
                        "alias": "srcSICommMap"
                    },
                    {
                        "resource_type": "PolicyServiceInstance",
                        "join_condition": "path:$36.service_instance_path",
                        "alias": "srcServiInstances"
                    },
                    {
                        "resource_type": "RedirectionCommunicationEntry",
                        "join_condition": "destination_groups:path",
                        "alias": "destSICommEntries"
                    },
                    {
                        "resource_type": "RedirectionCommunicationMap",
                        "join_condition": "path:$38.parent_path",
                        "alias": "destSICommMap"
                    },
                    {
                        "resource_type": "PolicyServiceInstance",
                        "join_condition": "path:$39.service_instance_path",
                        "alias": "destServiInstances"
                    },
                    {
                        "resource_type": "IPFIXDFWProfile",
                        "join_condition": "path:$7.ipfix_dfw_profile_path",
                        "alias": "AppliedToIPFIXDFWProfile"
                    },
                    {
                        "resource_type": "LBPool",
                        "join_condition": "member_group.group_path:path",
                        "alias": "LBPool"
                    },
                    {
                        "resource_type": "RedirectionRule",
                        "join_condition": "scope:path",
                        "alias": "RedirectionRuleAppliedTo"
                    },
                    {
                        "resource_type": "RedirectionPolicy",
                        "join_condition": "path:$43.parent_path",
                        "alias": "RedirectionAppliedToSections"
                    },
                    {
                        "resource_type": "PolicyFirewallFloodProtectionProfileBindingMap",
                        "join_condition": "parent_path:path",
                        "alias": "PolicyFirewallFloodProtectionProfileBindingMap"
                    },
                    {
                        "resource_type": "DistributedFloodProtectionProfile",
                        "join_condition": "path:$45.profile_path",
                        "alias": "DistributedFloodProtectionProfile"
                    },
                    {
                        "resource_type": "DnsSecurityProfileBindingMap",
                        "join_condition": "parent_path:path",
                        "alias": "DnsSecurityProfileBindingMap"
                    },
                    {
                        "resource_type": "DnsSecurityProfile",
                        "join_condition": "path:$47.profile_path",
                        "alias": "DnsSecurityProfile"
                    },
                    {
                        "resource_type": "PolicyFirewallSessionTimerProfileBindingMap",
                        "join_condition": "parent_path:path",
                        "alias": "PolicyFirewallSessionTimerProfileBindingMap"
                    },
                    {
                        "resource_type": "PolicyFirewallSessionTimerProfile",
                        "join_condition": "path:$49.firewall_session_timer_profile_path",
                        "alias": "PolicyFirewallSessionTimerProfile"
                    }
                ],
                "context": "projects:ALL"
            }
            response = requests.post(self._url + "/policy/api/v1/search/aggregate",
                                     headers=self.headers, json=post_body, cookies=self.cookie, verify=False)
            NsxSecurityGroup.api_counter += 1
            list_related_dfw_rules = []
            list_related_idps_rules = []
            list_other_related = []
            if response:
                try:
                    response_body_related = response.json().get(
                        "results", [{}])[0].get("related", [])
                    for item in response_body_related:
                        if item.get("alias", "") == "SrcDfwRules":
                            for each_SrcDfwRule in item.get("results", []):
                                if "gateway-policies" in each_SrcDfwRule.get("path"):
                                    if "GFW | SRC_GRP" + " | RuleID: " + str(each_SrcDfwRule.get("rule_id", "NONE")) + " | " + each_SrcDfwRule.get("display_name", "NONE") not in list_related_dfw_rules:
                                        list_related_dfw_rules.append("GFW | SRC_GRP" + " | RuleID: " + str(each_SrcDfwRule.get(
                                            "rule_id", "NONE")) + " | " + each_SrcDfwRule.get("display_name", "NONE"))
                                if "security-policies" in each_SrcDfwRule.get("path"):
                                    if "DFW | SRC_GRP" + " | RuleID: " + str(each_SrcDfwRule.get("rule_id", "NONE")) + " | " + each_SrcDfwRule.get("display_name", "NONE") not in list_related_dfw_rules:
                                        list_related_dfw_rules.append("DFW | SRC_GRP" + " | RuleID: " + str(each_SrcDfwRule.get(
                                            "rule_id", "NONE")) + " | " + each_SrcDfwRule.get("display_name", "NONE"))

                        if item.get("alias", "") == "DestDfwRules":
                            for each_DestDfwRule in item.get("results", []):
                                if "gateway-policies" in each_DestDfwRule.get("path"):
                                    if "GFW | DST_GRP" + " | RuleID: " + str(each_DestDfwRule.get("rule_id", "NONE")) + " | " + each_DestDfwRule.get("display_name", "NONE") not in list_related_dfw_rules:
                                        list_related_dfw_rules.append("GFW | DST_GRP" + " | RuleID: " + str(each_DestDfwRule.get(
                                            "rule_id", "NONE")) + " | " + each_DestDfwRule.get("display_name", "NONE"))
                                if "security-policies" in each_DestDfwRule.get("path"):
                                    if "DFW | DST_GRP" + " | RuleID: " + str(each_DestDfwRule.get("rule_id", "NONE")) + " | " + each_DestDfwRule.get("display_name", "NONE") not in list_related_dfw_rules:
                                        list_related_dfw_rules.append("DFW | DST_GRP" + " | RuleID: " + str(each_DestDfwRule.get(
                                            "rule_id", "NONE")) + " | " + each_DestDfwRule.get("display_name", "NONE"))

                        if item.get("alias", "") == "DfwRuleAppliedTo":
                            for each_DfwRuleAppliedTo in item.get("results", []):
                                if "DFW | RULE_APPLIED_TO" + " | RuleID: " + str(each_DfwRuleAppliedTo.get("rule_id", "NONE")) + " | " + each_DfwRuleAppliedTo.get("display_name", "NONE") not in list_related_dfw_rules:
                                    list_related_dfw_rules.append("DFW | RULE_APPLIED_TO" + " | RuleID: " + str(each_DfwRuleAppliedTo.get(
                                        "rule_id", "NONE")) + " | " + each_DfwRuleAppliedTo.get("display_name", "NONE"))

                        if item.get("alias", "") == "SecurityPolicyAppliedToSection":
                            for each_SecurityPolicyAppliedToSection in item.get("results", []):
                                if "DFW | SEC_POLICY_APPLIED_TO" + " | " + each_SecurityPolicyAppliedToSection.get("display_name", "NONE") not in list_related_dfw_rules:
                                    list_related_dfw_rules.append(
                                        "DFW | SEC_POLICY_APPLIED_TO" + " | " + each_SecurityPolicyAppliedToSection.get("display_name", "NONE"))

                        if item.get("alias", "") == "SrcIdsRules":
                            for each_SrcIdsRule in item.get("results", []):
                                if "intrusion-service-policies" in each_SrcIdsRule.get("path"):
                                    # D-MPS doesn't support source and destination groups. ONly Applied-To is supported. This code block is for future support
                                    if "/malware-prevention-service/" in ",".join(each_SrcIdsRule.get("ids_profiles")):
                                        if "D-MPS | SRC_GRP" + " | RuleID: " + str(each_SrcIdsRule.get("rule_id", "NONE")) + " | " + each_SrcIdsRule.get("display_name", "NONE") not in list_related_idps_rules:
                                            list_related_idps_rules.append("D-MPS | SRC_GRP" + " | RuleID: " + str(each_SrcIdsRule.get(
                                                "rule_id", "NONE")) + " | " + each_SrcIdsRule.get("display_name", "NONE"))
                                    else:
                                        if "D-IDPS | SRC_GRP" + " | RuleID: " + str(each_SrcIdsRule.get("rule_id", "NONE")) + " | " + each_SrcIdsRule.get("display_name", "NONE") not in list_related_idps_rules:
                                            list_related_idps_rules.append("D-IDPS | SRC_GRP" + " | RuleID: " + str(
                                                each_SrcIdsRule.get("rule_id", "NONE")) + " | " + each_SrcIdsRule.get("display_name", "NONE"))
                                if "intrusion-service-gateway-policies" in each_SrcIdsRule.get("path"):
                                    if "/malware-prevention-service/" in ",".join(each_SrcIdsRule.get("ids_profiles")):
                                        if "G-MPS | SRC_GRP" + " | RuleID: " + str(each_SrcIdsRule.get("rule_id", "NONE")) + " | " + each_SrcIdsRule.get("display_name", "NONE") not in list_related_idps_rules:
                                            list_related_idps_rules.append("G-MPS | SRC_GRP" + " | RuleID: " + str(each_SrcIdsRule.get(
                                                "rule_id", "NONE")) + " | " + each_SrcIdsRule.get("display_name", "NONE"))
                                    else:
                                        if "G-IDPS | SRC_GRP" + " | RuleID: " + str(each_SrcIdsRule.get("rule_id", "NONE")) + " | " + each_SrcIdsRule.get("display_name", "NONE") not in list_related_idps_rules:
                                            list_related_idps_rules.append("G-IDPS | SRC_GRP" + " | RuleID: " + str(
                                                each_SrcIdsRule.get("rule_id", "NONE")) + " | " + each_SrcIdsRule.get("display_name", "NONE"))

                        if item.get("alias", "") == "DestIdsRules":
                            for each_DestIdsRule in item.get("results", []):
                                if "intrusion-service-policies" in each_DestIdsRule.get("path"):
                                    # D-MPS doesn't support source and destination groups. ONly Applied-To is supported. This code block is for future support
                                    if "/malware-prevention-service/" in ",".join(each_DestIdsRule.get("ids_profiles")):
                                        if "D-MPS | DST_GRP" + " | RuleID: " + str(each_DestIdsRule.get("rule_id", "NONE")) + " | " + each_DestIdsRule.get("display_name", "NONE") not in list_related_idps_rules:
                                            list_related_idps_rules.append("D-MPS | DST_GRP" + " | RuleID: " + str(each_DestIdsRule.get(
                                                "rule_id", "NONE")) + " | " + each_DestIdsRule.get("display_name", "NONE"))
                                    else:
                                        if "D-IDPS | DST_GRP" + " | RuleID: " + str(each_DestIdsRule.get("rule_id", "NONE")) + " | " + each_DestIdsRule.get("display_name", "NONE") not in list_related_idps_rules:
                                            list_related_idps_rules.append("D-IDPS | DST_GRP" + " | RuleID: " + str(each_DestIdsRule.get(
                                                "rule_id", "NONE")) + " | " + each_DestIdsRule.get("display_name", "NONE"))
                                if "intrusion-service-gateway-policies" in each_DestIdsRule.get("path"):
                                    if "/malware-prevention-service/" in ",".join(each_DestIdsRule.get("ids_profiles")):
                                        if "G-MPS | DST_GRP" + " | RuleID: " + str(each_DestIdsRule.get("rule_id", "NONE")) + " | " + each_DestIdsRule.get("display_name", "NONE") not in list_related_idps_rules:
                                            list_related_idps_rules.append("G-MPS | DST_GRP" + " | RuleID: " + str(each_DestIdsRule.get(
                                                "rule_id", "NONE")) + " | " + each_DestIdsRule.get("display_name", "NONE"))
                                    else:
                                        if "G-IDPS | DST_GRP" + " | RuleID: " + str(each_DestIdsRule.get("rule_id", "NONE")) + " | " + each_DestIdsRule.get("display_name", "NONE") not in list_related_idps_rules:
                                            list_related_idps_rules.append("G-IDPS | DST_GRP" + " | RuleID: " + str(each_DestIdsRule.get(
                                                "rule_id", "NONE")) + " | " + each_DestIdsRule.get("display_name", "NONE"))

                        if item.get("alias", "") == "IdsRuleAppliedTo":
                            for each_IdsRuleAppliedTo in item.get("results", []):
                                if "/malware-prevention-service/" in ",".join(each_IdsRuleAppliedTo.get("ids_profiles")):
                                    if "D-MPS | RULE_APPLIED_TO" + " | RuleID: " + str(each_IdsRuleAppliedTo.get("rule_id", "NONE")) + " | " + each_IdsRuleAppliedTo.get("display_name", "NONE") not in list_related_idps_rules:
                                        list_related_idps_rules.append("D-MPS | RULE_APPLIED_TO" + " | RuleID: " + str(
                                            each_IdsRuleAppliedTo.get("rule_id", "NONE")) + " | " + each_IdsRuleAppliedTo.get("display_name", "NONE"))
                                else:
                                    if "D-IDPS | RULE_APPLIED_TO" + " | RuleID: " + str(each_IdsRuleAppliedTo.get("rule_id", "NONE")) + " | " + each_IdsRuleAppliedTo.get("display_name", "NONE") not in list_related_idps_rules:
                                        list_related_idps_rules.append("D-IDPS | RULE_APPLIED_TO" + " | RuleID: " + str(
                                            each_IdsRuleAppliedTo.get("rule_id", "NONE")) + " | " + each_IdsRuleAppliedTo.get("display_name", "NONE"))

                        # Checking other dependent areas
                        list_match_points = ['srcPortMirror', 'destPortMirror', 'destPortMirrorProfile', 'groupMonitoringProfileBindingMap', 'srcPortMirrorProfile', 'AppliedToIPFIXL2Profile', 'ParentGroups', 'ExclusionList', 'ParentMaliciousIPGroups', 'SharedResource', 'Share', 'SrcRedirectionRules', 'SrcRedirectionSections', 'DestRedirectionRules', 'DestRedirectionSections', 'EndpointRules', 'EndpointSections', 'poolaccess', 'lbrules', 'lbservers',
                                             'srcSICommEntries', 'srcSICommMap', 'srcServiInstances', 'destSICommEntries', 'destSICommMap', 'destServiInstances', 'AppliedToIPFIXDFWProfile', 'RedirectionRuleAppliedTo', 'RedirectionAppliedToSections', 'PolicyFirewallFloodProtectionProfileBindingMap', 'DistributedFloodProtectionProfile', 'DnsSecurityProfileBindingMap', 'DnsSecurityProfile', 'PolicyFirewallSessionTimerProfileBindingMap', 'PolicyFirewallSessionTimerProfile', 'LBPool']
                        for each_match_point in list_match_points:
                            if item.get("alias", "") == each_match_point:
                                if item.get("result_count"):
                                    list_other_related.append(each_match_point)

                except:
                    list_related_dfw_rules = [
                        "FLAGGED_ITEM, See skipped settings sheet for more information"]
                    list_related_idps_rules = [
                        "FLAGGED_ITEM, See skipped settings sheet for more information"]
                    list_other_related = [
                        "FLAGGED_ITEM, See skipped settings sheet for more information"]
                    dict_data_skipped_csv = {
                        "Object": ["Security Group (Local)"],
                        "Name": [each.get("display_name", "None")],
                        "ID": [each.get("id", "None")],
                        "Setting": ["Where Used Information"],
                        "Json_body": [json.dumps(response.json(), indent=4)]
                    }
                    df_dict_data_skipped_csv = pandas.DataFrame(
                        dict_data_skipped_csv)
                    df_dict_data_skipped_csv.to_csv(
                        f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, index=False, mode="a")
            list_related_dfw_rules_to_str = "\n".join(list_related_dfw_rules)
            list_related_idps_rules_to_str = "\n".join(list_related_idps_rules)
            list_other_related_to_str = "\n".join(list_other_related)

            dict_df = {
                "Name": [each.get("display_name", "None")],
                "ID": [each.get("id", "None")],
                "Member-Types": [data1_to_str],
                "DVPG": [data2_to_str],
                "DV Ports": [data3_to_str],
                "IP Addresses": [data4_to_str],
                "Virtual Machines": [data5_to_str],
                "Segments": [data6_to_str],
                "Segment Ports": [data7_to_str],
                "VIFs Count": [vifs_count],
                "Effective Member Count": [effective_member_count],
                "Has Dynamic Membership": [is_dynamic],
                "Parent Groups": [data8_to_str],
                "Related DFW / GFW Rules": [list_related_dfw_rules_to_str],
                "Related IDPS / MPS Rules": [list_related_idps_rules_to_str],
                "Other Related In-Use Areas": [list_other_related_to_str],
                "Tags defining membership": [tag_string]
            }

            df = pandas.DataFrame(dict_df)
            df.to_csv(
                f"./Artifacts_{self._url[len('https://'):]}/vDefend_groups_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
        print()

    def export_globalgroup_xref(self):
        dict_csv_headers = {
            "Global Group": [],
            "Path": [],
            "Related local DFW Rules": [],
            "Related Local IDPS / MPS Rules": [],
            "Other Related local In-Use Areas": []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(
            f"./Artifacts_{self._url[len('https://'):]}/vDefend_global_groups_Xref_{self._url[len('https://'):]}.csv", header=True, index=False)

        # Get IP Based global groups fro flaggingin security policies
        self.list_global_groups_path_ip_based = []

        # Get local group's extended information
        for each in tqdm(self.list_all_gm_groups, desc="Exporting vDefend Global Groups Cross Ref Info....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            response_ipbased = requests.get(self._url + "/policy/api/v1" + each.get(
                "path") + "/member-types", headers=self.headers, cookies=self.cookie, verify=False)
            NsxSecurityGroup.api_counter += 1
            if response_ipbased and response_ipbased.json().get("results", "NONE") == ["IPAddress"]:
                self.list_global_groups_path_ip_based.append(
                    each.get("path", "None"))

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
                    },
                    {
                        "resource_type": "RedirectionRule",
                        "join_condition": "source_groups:path",
                        "alias": "SrcRedirectionRules"
                    },
                    {
                        "resource_type": "RedirectionPolicy",
                        "join_condition": "path:$26.parent_path",
                        "alias": "SrcRedirectionSections"
                    },
                    {
                        "resource_type": "RedirectionRule",
                        "join_condition": "destination_groups:path",
                        "alias": "DestRedirectionRules"
                    },
                    {
                        "resource_type": "RedirectionPolicy",
                        "join_condition": "path:$28.parent_path",
                        "alias": "DestRedirectionSections"
                    },
                    {
                        "resource_type": "EndpointRule",
                        "join_condition": "groups:path",
                        "alias": "EndpointRules"
                    },
                    {
                        "resource_type": "EndpointPolicy",
                        "join_condition": "path:$30.parent_path",
                        "alias": "EndpointSections"
                    },
                    {
                        "resource_type": "PolicyLbPoolAccess",
                        "join_condition": "parent_path:path",
                        "alias": "poolaccess"
                    },
                    {
                        "resource_type": "PolicyLbRule",
                        "join_condition": "parent_path:$32.path",
                        "alias": "lbrules"
                    },
                    {
                        "resource_type": "TcpPolicyLbVirtualServer OR UdpPolicyLbVirtualServer OR HttpPolicyLbVirtualServer OR HttpsPolicyLbVirtualServer OR CustomPolicyLbVirtualServer",
                        "join_condition": "path:$27.lb_virtual_server",
                        "alias": "lbservers"
                    },
                    {
                        "resource_type": "RedirectionCommunicationEntry",
                        "join_condition": "source_groups:path",
                        "alias": "srcSICommEntries"
                    },
                    {
                        "resource_type": "RedirectionCommunicationMap",
                        "join_condition": "path:$35.parent_path",
                        "alias": "srcSICommMap"
                    },
                    {
                        "resource_type": "PolicyServiceInstance",
                        "join_condition": "path:$36.service_instance_path",
                        "alias": "srcServiInstances"
                    },
                    {
                        "resource_type": "RedirectionCommunicationEntry",
                        "join_condition": "destination_groups:path",
                        "alias": "destSICommEntries"
                    },
                    {
                        "resource_type": "RedirectionCommunicationMap",
                        "join_condition": "path:$38.parent_path",
                        "alias": "destSICommMap"
                    },
                    {
                        "resource_type": "PolicyServiceInstance",
                        "join_condition": "path:$39.service_instance_path",
                        "alias": "destServiInstances"
                    },
                    {
                        "resource_type": "IPFIXDFWProfile",
                        "join_condition": "path:$7.ipfix_dfw_profile_path",
                        "alias": "AppliedToIPFIXDFWProfile"
                    },
                    {
                        "resource_type": "LBPool",
                        "join_condition": "member_group.group_path:path",
                        "alias": "LBPool"
                    },
                    {
                        "resource_type": "RedirectionRule",
                        "join_condition": "scope:path",
                        "alias": "RedirectionRuleAppliedTo"
                    },
                    {
                        "resource_type": "RedirectionPolicy",
                        "join_condition": "path:$43.parent_path",
                        "alias": "RedirectionAppliedToSections"
                    },
                    {
                        "resource_type": "PolicyFirewallFloodProtectionProfileBindingMap",
                        "join_condition": "parent_path:path",
                        "alias": "PolicyFirewallFloodProtectionProfileBindingMap"
                    },
                    {
                        "resource_type": "DistributedFloodProtectionProfile",
                        "join_condition": "path:$45.profile_path",
                        "alias": "DistributedFloodProtectionProfile"
                    },
                    {
                        "resource_type": "DnsSecurityProfileBindingMap",
                        "join_condition": "parent_path:path",
                        "alias": "DnsSecurityProfileBindingMap"
                    },
                    {
                        "resource_type": "DnsSecurityProfile",
                        "join_condition": "path:$47.profile_path",
                        "alias": "DnsSecurityProfile"
                    },
                    {
                        "resource_type": "PolicyFirewallSessionTimerProfileBindingMap",
                        "join_condition": "parent_path:path",
                        "alias": "PolicyFirewallSessionTimerProfileBindingMap"
                    },
                    {
                        "resource_type": "PolicyFirewallSessionTimerProfile",
                        "join_condition": "path:$49.firewall_session_timer_profile_path",
                        "alias": "PolicyFirewallSessionTimerProfile"
                    }
                ],
                "context": "projects:ALL"
            }
            response = requests.post(self._url + "/policy/api/v1/search/aggregate",
                                     headers=self.headers, json=post_body, cookies=self.cookie, verify=False)
            NsxSecurityGroup.api_counter += 1
            list_related_dfw_rules = []
            list_related_idps_rules = []
            list_other_related = []
            if response:
                try:
                    response_body_related = response.json().get(
                        "results", [{}])[0].get("related", [])
                    for item in response_body_related:
                        if item.get("alias", "") == "SrcDfwRules":
                            for each_SrcDfwRule in item.get("results", []):
                                if "gateway-policies" in each_SrcDfwRule.get("path") and "/global-infra/" not in each_SrcDfwRule.get("path"):
                                    if "GFW | SRC_GRP" + " | RuleID: " + str(each_SrcDfwRule.get("rule_id", "NONE")) + " | " + each_SrcDfwRule.get("display_name", "NONE") not in list_related_dfw_rules:
                                        list_related_dfw_rules.append("GFW | SRC_GRP" + " | RuleID: " + str(each_SrcDfwRule.get(
                                            "rule_id", "NONE")) + " | " + each_SrcDfwRule.get("display_name", "NONE"))
                                if "security-policies" in each_SrcDfwRule.get("path") and "/global-infra/" not in each_SrcDfwRule.get("path"):
                                    if "DFW | SRC_GRP" + " | RuleID: " + str(each_SrcDfwRule.get("rule_id", "NONE")) + " | " + each_SrcDfwRule.get("display_name", "NONE") not in list_related_dfw_rules:
                                        list_related_dfw_rules.append("DFW | SRC_GRP" + " | RuleID: " + str(each_SrcDfwRule.get(
                                            "rule_id", "NONE")) + " | " + each_SrcDfwRule.get("display_name", "NONE"))

                        if item.get("alias", "") == "DestDfwRules":
                            for each_DestDfwRule in item.get("results", []):
                                if "gateway-policies" in each_DestDfwRule.get("path") and "/global-infra/" not in each_DestDfwRule.get("path"):
                                    if "GFW | DST_GRP" + " | RuleID: " + str(each_DestDfwRule.get("rule_id", "NONE")) + " | " + each_DestDfwRule.get("display_name", "NONE") not in list_related_dfw_rules:
                                        list_related_dfw_rules.append("GFW | DST_GRP" + " | RuleID: " + str(each_DestDfwRule.get(
                                            "rule_id", "NONE")) + " | " + each_DestDfwRule.get("display_name", "NONE"))
                                if "security-policies" in each_DestDfwRule.get("path") and "/global-infra/" not in each_DestDfwRule.get("path"):
                                    if "DFW | DST_GRP" + " | RuleID: " + str(each_DestDfwRule.get("rule_id", "NONE")) + " | " + each_DestDfwRule.get("display_name", "NONE") not in list_related_dfw_rules:
                                        list_related_dfw_rules.append("DFW | DST_GRP" + " | RuleID: " + str(each_DestDfwRule.get(
                                            "rule_id", "NONE")) + " | " + each_DestDfwRule.get("display_name", "NONE"))

                        if item.get("alias", "") == "DfwRuleAppliedTo":
                            for each_DfwRuleAppliedTo in item.get("results", []):
                                if "/global-infra/" not in each_DfwRuleAppliedTo.get("path"):
                                    if "DFW | RULE_APPLIED_TO" + " | RuleID: " + str(each_DfwRuleAppliedTo.get("rule_id", "NONE")) + " | " + each_DfwRuleAppliedTo.get("display_name", "NONE") not in list_related_dfw_rules:
                                        list_related_dfw_rules.append("DFW | RULE_APPLIED_TO" + " | RuleID: " + str(each_DfwRuleAppliedTo.get(
                                            "rule_id", "NONE")) + " | " + each_DfwRuleAppliedTo.get("display_name", "NONE"))

                        if item.get("alias", "") == "SecurityPolicyAppliedToSection":
                            for each_SecurityPolicyAppliedToSection in item.get("results", []):
                                if "/global-infra/" not in each_SecurityPolicyAppliedToSection.get("path"):
                                    if "DFW | SEC_POLICY_APPLIED_TO" + " | " + each_SecurityPolicyAppliedToSection.get("display_name", "NONE") not in list_related_dfw_rules:
                                        list_related_dfw_rules.append(
                                            "DFW | SEC_POLICY_APPLIED_TO" + " | " + each_SecurityPolicyAppliedToSection.get("display_name", "NONE"))

                        if item.get("alias", "") == "SrcIdsRules":
                            for each_SrcIdsRule in item.get("results", []):
                                if "intrusion-service-policies" in each_SrcIdsRule.get("path"):
                                    # D-MPS doesn't support source and destination groups. ONly Applied-To is supported. This code block is for future support
                                    if "/malware-prevention-service/" in ",".join(each_SrcIdsRule.get("ids_profiles")):
                                        if "D-MPS | SRC_GRP" + " | RuleID: " + str(each_SrcIdsRule.get("rule_id", "NONE")) + " | " + each_SrcIdsRule.get("display_name", "NONE") not in list_related_idps_rules:
                                            list_related_idps_rules.append("D-MPS | SRC_GRP" + " | RuleID: " + str(each_SrcIdsRule.get(
                                                "rule_id", "NONE")) + " | " + each_SrcIdsRule.get("display_name", "NONE"))
                                    else:
                                        if "D-IDPS | SRC_GRP" + " | RuleID: " + str(each_SrcIdsRule.get("rule_id", "NONE")) + " | " + each_SrcIdsRule.get("display_name", "NONE") not in list_related_idps_rules:
                                            list_related_idps_rules.append("D-IDPS | SRC_GRP" + " | RuleID: " + str(
                                                each_SrcIdsRule.get("rule_id", "NONE")) + " | " + each_SrcIdsRule.get("display_name", "NONE"))
                                if "intrusion-service-gateway-policies" in each_SrcIdsRule.get("path"):
                                    if "/malware-prevention-service/" in ",".join(each_SrcIdsRule.get("ids_profiles")):
                                        if "G-MPS | SRC_GRP" + " | RuleID: " + str(each_SrcIdsRule.get("rule_id", "NONE")) + " | " + each_SrcIdsRule.get("display_name", "NONE") not in list_related_idps_rules:
                                            list_related_idps_rules.append("G-MPS | SRC_GRP" + " | RuleID: " + str(each_SrcIdsRule.get(
                                                "rule_id", "NONE")) + " | " + each_SrcIdsRule.get("display_name", "NONE"))
                                    else:
                                        if "G-IDPS | SRC_GRP" + " | RuleID: " + str(each_SrcIdsRule.get("rule_id", "NONE")) + " | " + each_SrcIdsRule.get("display_name", "NONE") not in list_related_idps_rules:
                                            list_related_idps_rules.append("G-IDPS | SRC_GRP" + " | RuleID: " + str(
                                                each_SrcIdsRule.get("rule_id", "NONE")) + " | " + each_SrcIdsRule.get("display_name", "NONE"))

                        if item.get("alias", "") == "DestIdsRules":
                            for each_DestIdsRule in item.get("results", []):
                                if "intrusion-service-policies" in each_DestIdsRule.get("path"):
                                    # D-MPS doesn't support source and destination groups. ONly Applied-To is supported. This code block is for future support
                                    if "/malware-prevention-service/" in ",".join(each_DestIdsRule.get("ids_profiles")):
                                        if "D-MPS | DST_GRP" + " | RuleID: " + str(each_DestIdsRule.get("rule_id", "NONE")) + " | " + each_DestIdsRule.get("display_name", "NONE") not in list_related_idps_rules:
                                            list_related_idps_rules.append("D-MPS | DST_GRP" + " | RuleID: " + str(each_DestIdsRule.get(
                                                "rule_id", "NONE")) + " | " + each_DestIdsRule.get("display_name", "NONE"))
                                    else:
                                        if "D-IDPS | DST_GRP" + " | RuleID: " + str(each_DestIdsRule.get("rule_id", "NONE")) + " | " + each_DestIdsRule.get("display_name", "NONE") not in list_related_idps_rules:
                                            list_related_idps_rules.append("D-IDPS | DST_GRP" + " | RuleID: " + str(each_DestIdsRule.get(
                                                "rule_id", "NONE")) + " | " + each_DestIdsRule.get("display_name", "NONE"))
                                if "intrusion-service-gateway-policies" in each_DestIdsRule.get("path"):
                                    if "/malware-prevention-service/" in ",".join(each_DestIdsRule.get("ids_profiles")):
                                        if "G-MPS | DST_GRP" + " | RuleID: " + str(each_DestIdsRule.get("rule_id", "NONE")) + " | " + each_DestIdsRule.get("display_name", "NONE") not in list_related_idps_rules:
                                            list_related_idps_rules.append("G-MPS | DST_GRP" + " | RuleID: " + str(each_DestIdsRule.get(
                                                "rule_id", "NONE")) + " | " + each_DestIdsRule.get("display_name", "NONE"))
                                    else:
                                        if "G-IDPS | DST_GRP" + " | RuleID: " + str(each_DestIdsRule.get("rule_id", "NONE")) + " | " + each_DestIdsRule.get("display_name", "NONE") not in list_related_idps_rules:
                                            list_related_idps_rules.append("G-IDPS | DST_GRP" + " | RuleID: " + str(each_DestIdsRule.get(
                                                "rule_id", "NONE")) + " | " + each_DestIdsRule.get("display_name", "NONE"))

                        if item.get("alias", "") == "IdsRuleAppliedTo":
                            for each_IdsRuleAppliedTo in item.get("results", []):
                                if "/malware-prevention-service/" in ",".join(each_IdsRuleAppliedTo.get("ids_profiles")):
                                    if "D-MPS | RULE_APPLIED_TO" + " | RuleID: " + str(each_IdsRuleAppliedTo.get("rule_id", "NONE")) + " | " + each_IdsRuleAppliedTo.get("display_name", "NONE") not in list_related_idps_rules:
                                        list_related_idps_rules.append("D-MPS | RULE_APPLIED_TO" + " | RuleID: " + str(
                                            each_IdsRuleAppliedTo.get("rule_id", "NONE")) + " | " + each_IdsRuleAppliedTo.get("display_name", "NONE"))
                                else:
                                    if "D-IDPS | RULE_APPLIED_TO" + " | RuleID: " + str(each_IdsRuleAppliedTo.get("rule_id", "NONE")) + " | " + each_IdsRuleAppliedTo.get("display_name", "NONE") not in list_related_idps_rules:
                                        list_related_idps_rules.append("D-IDPS | RULE_APPLIED_TO" + " | RuleID: " + str(
                                            each_IdsRuleAppliedTo.get("rule_id", "NONE")) + " | " + each_IdsRuleAppliedTo.get("display_name", "NONE"))

                        # Checking other dependent areas
                        list_match_points = ['srcPortMirror', 'destPortMirror', 'destPortMirrorProfile', 'groupMonitoringProfileBindingMap', 'srcPortMirrorProfile', 'AppliedToIPFIXL2Profile', 'ParentGroups', 'ExclusionList', 'ParentMaliciousIPGroups', 'SharedResource', 'Share', 'SrcRedirectionRules', 'SrcRedirectionSections', 'DestRedirectionRules', 'DestRedirectionSections', 'EndpointRules', 'EndpointSections', 'poolaccess', 'lbrules', 'lbservers',
                                             'srcSICommEntries', 'srcSICommMap', 'srcServiInstances', 'destSICommEntries', 'destSICommMap', 'destServiInstances', 'AppliedToIPFIXDFWProfile', 'RedirectionRuleAppliedTo', 'RedirectionAppliedToSections', 'PolicyFirewallFloodProtectionProfileBindingMap', 'DistributedFloodProtectionProfile', 'DnsSecurityProfileBindingMap', 'DnsSecurityProfile', 'PolicyFirewallSessionTimerProfileBindingMap', 'PolicyFirewallSessionTimerProfile', 'LBPool']
                        for each_match_point in list_match_points:
                            if item.get("alias", "") == each_match_point:
                                if item.get("result_count"):
                                    list_other_related.append(each_match_point)

                except:
                    list_related_dfw_rules = [
                        "FLAGGED_ITEM, See skipped settings sheet for more information"]
                    list_related_idps_rules = [
                        "FLAGGED_ITEM, See skipped settings sheet for more information"]
                    list_other_related = [
                        "FLAGGED_ITEM, See skipped settings sheet for more information"]
                    dict_data_skipped_csv = {
                        "Object": ["Security Group (Local)"],
                        "Name": [each.get("display_name", "None")],
                        "ID": [each.get("id", "None")],
                        "Setting": ["Where Used Information"],
                        "Json_body": [json.dumps(response.json(), indent=4)]
                    }
                    df_dict_data_skipped_csv = pandas.DataFrame(
                        dict_data_skipped_csv)
                    df_dict_data_skipped_csv.to_csv(
                        f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, index=False, mode="a")
            list_related_dfw_rules_to_str = "\n".join(list_related_dfw_rules)
            list_related_idps_rules_to_str = "\n".join(list_related_idps_rules)
            list_other_related_to_str = "\n".join(list_other_related)

            dict_df = {
                "Global Group": [each.get("display_name", "None")],
                "Path": [each.get("path", "None")],
                "Related local DFW Rules": [list_related_dfw_rules_to_str],
                "Related Local IDPS / MPS Rules": [list_related_idps_rules_to_str],
                "Other Related local In-Use Areas": [list_other_related_to_str]
            }

            df = pandas.DataFrame(dict_df)
            df.to_csv(
                f"./Artifacts_{self._url[len('https://'):]}/vDefend_global_groups_Xref_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
        print()
