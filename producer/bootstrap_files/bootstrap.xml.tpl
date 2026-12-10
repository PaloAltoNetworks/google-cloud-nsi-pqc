<?xml version="1.0"?>
<!--
  PANW PQC lab - VM-Series bootstrap configuration (rendered by Terraform, producer/main.tf).

  Rendered values:
    * admin password HASH + SSH public key
    * one loopback per zone = that zone's internal LB forwarding-rule IP (answers the LB
      HTTPS health check; the IPs are statically assigned: subnet_cidr_data host .11, .12 ...)
    * ethernet1/1 (single-arm NSI / GENEVE dataplane), logical router + default route
    * zones, address objects, security rules, lab vulnerability profile, update schedule

  NOT rendered (on purpose):
    * certificates / ssl-decrypt - a plain PEM key in bootstrap.xml breaks every commit;
      02-configure-ngfw.sh imports them over the XML API after the firewall is up.
    * decryption rules / PQC decryption profiles / PQC signature exceptions / PQC IPsec VPN -
      the students build them in the lab (README.md, Modules 2-5).
-->
<config version="11.2.0" urldb="paloaltonetworks">
  <mgt-config>
    <users>
      <entry name="admin">
        <phash>${admin_password_hash}</phash>
        <permissions>
          <role-based>
            <superuser>yes</superuser>
          </role-based>
        </permissions>
        <public-key>${ssh_public_key_b64}</public-key>
      </entry>
    </users>
    <password-complexity>
      <enabled>yes</enabled>
      <minimum-length>8</minimum-length>
    </password-complexity>
  </mgt-config>
  <shared>
    <application/>
    <application-group/>
    <service/>
    <service-group/>
  </shared>
  <devices>
    <entry name="localhost.localdomain">
      <network>
        <interface>
          <ethernet>
            <entry name="ethernet1/1">
              <layer3>
                <dhcp-client>
                  <enable>yes</enable>
                  <create-default-route>no</create-default-route>
                </dhcp-client>
              </layer3>
            </entry>
          </ethernet>
          <loopback>
            <units>
%{ for lb in loopbacks ~}
              <entry name="${lb.name}">
                <ip>
                  <entry name="${lb.obj}"/>
                </ip>
                <interface-management-profile>gcp-lb-profile</interface-management-profile>
                <comment>LB forwarding rule ${lb.zone}</comment>
              </entry>
%{ endfor ~}
            </units>
          </loopback>
        </interface>
        <profiles>
          <interface-management-profile>
            <entry name="gcp-lb-profile">
              <https>yes</https>
              <permitted-ip>
%{ for r in health_check_ranges ~}
                <entry name="${r}"/>
%{ endfor ~}
              </permitted-ip>
            </entry>
          </interface-management-profile>
        </profiles>
        <logical-router>
          <entry name="default">
            <vrf>
              <entry name="default">
                <interface>
                  <member>ethernet1/1</member>
%{ for lb in loopbacks ~}
                  <member>${lb.name}</member>
%{ endfor ~}
                </interface>
                <routing-table>
                  <ip>
                    <static-route>
                      <entry name="default-route">
                        <destination>0.0.0.0/0</destination>
                        <interface>ethernet1/1</interface>
                        <nexthop>
                          <ip-address>${data_gateway}</ip-address>
                        </nexthop>
                        <metric>10</metric>
                      </entry>
                    </static-route>
                  </ip>
                </routing-table>
              </entry>
            </vrf>
          </entry>
        </logical-router>
      </network>
      <deviceconfig>
        <system>
          <type>
            <dhcp-client>
              <send-hostname>yes</send-hostname>
              <send-client-id>no</send-client-id>
              <accept-dhcp-hostname>yes</accept-dhcp-hostname>
              <accept-dhcp-domain>yes</accept-dhcp-domain>
            </dhcp-client>
          </type>
          <update-server>updates.paloaltonetworks.com</update-server>
          <update-schedule>
            <threats>
              <recurring>
                <every-30-mins>
                  <at>2</at>
                  <action>download-and-install</action>
                </every-30-mins>
              </recurring>
            </threats>
            <anti-virus>
              <recurring>
                <hourly>
                  <at>4</at>
                  <action>download-and-install</action>
                </hourly>
              </recurring>
            </anti-virus>
          </update-schedule>
          <timezone>UTC</timezone>
          <service>
            <disable-telnet>yes</disable-telnet>
            <disable-http>yes</disable-http>
          </service>
          <dns-setting>
            <servers>
              <primary>169.254.169.254</primary>
              <secondary>8.8.8.8</secondary>
            </servers>
          </dns-setting>
        </system>
        <setting>
          <advance-routing>yes</advance-routing>
          <config>
            <rematch>yes</rematch>
          </config>
        </setting>
      </deviceconfig>
      <vsys>
        <entry name="vsys1">
          <import>
            <network>
              <interface>
                <member>ethernet1/1</member>
%{ for lb in loopbacks ~}
                <member>${lb.name}</member>
%{ endfor ~}
              </interface>
            </network>
          </import>
          <zone>
            <entry name="data">
              <network>
                <layer3>
                  <member>ethernet1/1</member>
                </layer3>
              </network>
            </entry>
            <entry name="gcp-lb-check">
              <network>
                <layer3>
%{ for lb in loopbacks ~}
                  <member>${lb.name}</member>
%{ endfor ~}
                </layer3>
              </network>
            </entry>
          </zone>
          <address>
            <entry name="customer-vpc">
              <ip-netmask>${customer_cidr}</ip-netmask>
              <description>PQC lab customer VPC subnet</description>
            </entry>
            <entry name="pqc-web-server">
              <ip-netmask>${web_server_ip}/32</ip-netmask>
              <description>Host 1 - legacy Debian nginx server (classical TLS only)</description>
            </entry>
            <entry name="pqc-compromised-host">
              <ip-netmask>${compromised_host_ip}/32</ip-netmask>
              <description>Host 2 - compromised Linux host (pqc-check)</description>
            </entry>
%{ for i, r in health_check_ranges ~}
            <entry name="gcp-hc-range-${i + 1}">
              <ip-netmask>${r}</ip-netmask>
            </entry>
%{ endfor ~}
%{ for lb in loopbacks ~}
            <entry name="${lb.obj}">
              <ip-netmask>${lb.ip}/32</ip-netmask>
            </entry>
%{ endfor ~}
          </address>
          <address-group>
            <entry name="gcp-hc-ranges">
              <static>
%{ for i, r in health_check_ranges ~}
                <member>gcp-hc-range-${i + 1}</member>
%{ endfor ~}
              </static>
            </entry>
            <entry name="gcp-lb-fwd-rules">
              <static>
%{ for lb in loopbacks ~}
                <member>${lb.obj}</member>
%{ endfor ~}
              </static>
            </entry>
          </address-group>

          <profiles>
            <vulnerability>
              <entry name="lab-vulnerability-protection">
                <description>PQC lab: covers every severity incl. informational (PQC signatures 93487-93506 are informational). Add the PQC exceptions in Use Case 3.</description>
                <rules>
                  <entry name="all-severities">
                    <action>
                      <default/>
                    </action>
                    <vendor-id>
                      <member>any</member>
                    </vendor-id>
                    <severity>
                      <member>any</member>
                    </severity>
                    <cve>
                      <member>any</member>
                    </cve>
                    <threat-name>any</threat-name>
                    <host>any</host>
                    <category>any</category>
                    <packet-capture>disable</packet-capture>
                  </entry>
                </rules>
              </entry>
            </vulnerability>
          </profiles>
          <rulebase>
            <security>
              <rules>
                <entry name="gcp-lb-check-allow" uuid="${rule_uuids["gcp-lb-check-allow"]}">
                  <from>
                    <member>any</member>
                  </from>
                  <to>
                    <member>gcp-lb-check</member>
                  </to>
                  <source>
                    <member>gcp-hc-ranges</member>
                  </source>
                  <destination>
                    <member>gcp-lb-fwd-rules</member>
                  </destination>
                  <source-user>
                    <member>any</member>
                  </source-user>
                  <category>
                    <member>any</member>
                  </category>
                  <application>
                    <member>any</member>
                  </application>
                  <service>
                    <member>service-https</member>
                  </service>
                  <action>allow</action>
                  <log-start>no</log-start>
                  <log-end>no</log-end>
                  <description>Internal LB health checks (HTTPS) to the loopbacks</description>
                </entry>
                <entry name="data-allow" uuid="${rule_uuids["data-allow"]}">
                  <from>
                    <member>data</member>
                  </from>
                  <to>
                    <member>data</member>
                  </to>
                  <source>
                    <member>any</member>
                  </source>
                  <destination>
                    <member>any</member>
                  </destination>
                  <source-user>
                    <member>any</member>
                  </source-user>
                  <category>
                    <member>any</member>
                  </category>
                  <application>
                    <member>any</member>
                  </application>
                  <service>
                    <member>any</member>
                  </service>
                  <action>allow</action>
                  <profile-setting>
                    <profiles>
                      <virus>
                        <member>default</member>
                      </virus>
                      <spyware>
                        <member>default</member>
                      </spyware>
                      <vulnerability>
                        <member>lab-vulnerability-protection</member>
                      </vulnerability>
                    </profiles>
                  </profile-setting>
                  <log-start>no</log-start>
                  <log-end>yes</log-end>
                  <description>NSI intercepted traffic (inbound + outbound) of the customer VPC</description>
                </entry>
              </rules>
            </security>
          </rulebase>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>

