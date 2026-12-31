# Packet Sniffer

## Overview

A Python packet sniffing program. Inspired by Wireshark. It uses Scapy to capture network packets, extracts information from those packets, and exports the data into a JSON format.

## Features

- Accepts user input for the amount of packets to collect.
- Separates the information from the Data Link, Network, and Transport layers of the OSI model.
- Puts the information into a JSON format.

## Technologies Used

- Python
- JSON
- Scapy

## Requirements

- Python
- Scapy

## Installation

1. Clone the repository.
2. Create a virtual environment.
3. Activate the virtual environment.
4. Install dependencies:

pip install -r requirements.txt

## Usage

Run the programm:

python packet_sniffer.py

## Reflection

This project was fun and exciting to work on. I have never used Scapy before, so it was challenging trying to learn how to use it. There are some obvious problems with this program. For starters, my program cannot handle all use cases that someone might want. There are protocols that my program does not handle, and this can be something that I work on in the future. My program primarily extracts information from Ethernet, IPv4, IPv6, TCP, and UDP packets.

For future ideas, I would like to add a GUI to make the packet capturing easier to view and manage. I would also like to add more functionality like filters.
