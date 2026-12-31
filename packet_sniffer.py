#The purpose of this project is to create a packet sniffer for networks you are connected to. Inspired by Wireshark.

#Possible Imports: Scapy, PyShark, socket, Pcapy / Pypcap, DPKT, json

#Phases - 1: Packet capture. 2: Separate the information from the packet. 3. Format the information into JSON.

#Logic - Capture and separate the information of the packets using Scapy. Then, format the packets into JSON.

import json
from scapy.all import *

#Capture packets, separate the information, and put it into a JSON format.
def main():
    while True: #User input for the packet sniffing.
        try:
            count = int(input("Enter the amount of packets you want to capture: "))
            if count <= 0:
                print("Please enter a positive integer. ")
                continue
            break
            
        except ValueError:
            print("Please enter a valid integer. ")

    packets = sniff(count=count) #The amount of packets to sniff based on the user input.
    packetArray = [] #Store the extracted information from each packet, and add it to this.
    for packet in packets:
        packetDict = { #Set up the information I want to collect based on each layer.
            "Ethernet": etherGrab(packet),
            "IP": ipGrab(packet),
            "Transport": tcpUdpGrab(packet)
        }

        packetArray.append(packetDict | {"Raw Packet Data": str(raw(packet))}) #Adding to the empty array in order to put all the packet information in the jsonify method.

    jsonify(packetArray)

#Make sure there is information on the data link layer (layer 2), and strip it.
def etherGrab(packet):
    if Ether in packet:
        etherInfo = {
            "Destination": packet[Ether].dst,
            "Source": packet[Ether].src,
            "Type": packet[Ether].type
        }

        return etherInfo

    return None

#Determine if IPv4 or IPv6 are being used, and strip the information from the network layer (layer 3).
#If it is not IPv4/IPv6, then return None.
def ipGrab(packet):
    if IP in packet:
        ipInfo = {
            "Protocol Version": "IPv4",
            "Version": packet[IP].version,
            "Internet Header Length": packet[IP].ihl,
            "Type of Service": packet[IP].tos,
            "Total Length": packet[IP].len,
            "ID": packet[IP].id,
            "Flags": str(packet[IP].flags), #Scapy returns a FlagValue object, so it must be made into something that can be put into JSON.
            "Fragments": packet[IP].frag,
            "Time to Live": packet[IP].ttl,
            "Protocol": packet[IP].proto,
            "Checksum": packet[IP].chksum,
            "Source": packet[IP].src,
            "Destination": packet[IP].dst
        }

        return ipInfo
    
    elif IPv6 in packet:
        ipInfo = {
            "Protocol Version": "IPv6",
            "Version": packet[IPv6].version,
            "Traffic Class": packet[IPv6].tc,
            "Flow Label": packet[IPv6].fl,
            "Payload Length": packet[IPv6].plen,
            "Next Header": packet[IPv6].nh,
            "Hop Limit": packet[IPv6].hlim,
            "Source": packet[IPv6].src,
            "Destination": packet[IPv6].dst
        }

        return ipInfo

    return None

#Determine which transport protocol is being used (layer 4), and if TCP/UDP are not being used, return "Other".
def tcpUdpGrab(packet):
    if TCP in packet:
        tcpUdpInfo = {
            "Protocol": "TCP",
            "Source Port": packet[TCP].sport,
            "Destination Port": packet[TCP].dport,
            "Sequence": packet[TCP].seq,
            "Acknowledgement": packet[TCP].ack,
            "Data Offset": packet[TCP].dataofs,
            "Reserved": packet[TCP].reserved,
            "Flags": str(packet[TCP].flags), #FlagValue object has to be converted to a string
            "Window Size": packet[TCP].window,
            "Checksum": packet[TCP].chksum,
            "Urgent Pointer": packet[TCP].urgptr
        }

        return tcpUdpInfo

    elif UDP in packet:
        tcpUdpInfo = {
            "Protocol": "UDP",
            "Source Port": packet[UDP].sport,
            "Destination Port": packet[UDP].dport,
            "Length": packet[UDP].len,
            "Checksum": packet[UDP].chksum
        }

        return tcpUdpInfo

    return {
        "Protocol": "Other"
    }

#Using the packet information provided, change it into a JSON format.
def jsonify(packets):
    with open("packets.json", "w", encoding="utf-8") as file:
        json.dump(packets, file, indent=4)

if __name__ == "__main__":
    main()