#include <pcap.h>
#include <stdbool.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <libnet.h>

void usage() {
	printf("syntax: pcap-test <interface>\n");
	printf("sample: pcap-test wlan0\n");
}

typedef struct {
	char* dev_;
} Param;

Param param = {
	.dev_ = NULL
};

bool parse(Param* param, int argc, char* argv[]) {
	if (argc != 2) {
		usage();
		return false;
	}
	param->dev_ = argv[1];
	return true;
}

int main(int argc, char* argv[]) {
	if (!parse(&param, argc, argv))
		return -1;

	char errbuf[PCAP_ERRBUF_SIZE];
	pcap_t* pcap = pcap_open_live(param.dev_, BUFSIZ, 1, 1000, errbuf);
	if (pcap == NULL) {
		fprintf(stderr, "pcap_open_live(%s) return null - %s\n", param.dev_, errbuf);
		return -1;
	}

	while (true) {
		struct pcap_pkthdr* header;
		const u_char* packet;
		int res = pcap_next_ex(pcap, &header, &packet);
		if (res == 0) continue;
		if (res == PCAP_ERROR || res == PCAP_ERROR_BREAK) {
			printf("pcap_next_ex return %d(%s)\n", res, pcap_geterr(pcap));
			break;
		}
		//printf("%u bytes captured\n", header->caplen);
		//if ((header -> caplen) < 14): => 
		//       continue;
		if ((header -> caplen) < 34) continue;
		
		struct libnet_ethernet_hdr* eth = (struct libnet_ethernet_hdr*)packet;
		if (ntohs(eth -> ether_type) != 0x0800) continue;

		struct libnet_ipv4_hdr* ip = (struct libnet_ipv4_hdr*) (packet + 14);
		int iplen = (ip -> ip_hl) * 4;
		if ((iplen < 20)||((14 + iplen) > header -> caplen)) continue;
		
		if ((ip -> ip_p) != 6) continue;
		struct libnet_tcp_hdr* tcp = (struct libnet_tcp_hdr*) (packet + 14 + iplen);
		if ((14 + iplen + 20) > header -> caplen) continue;

		int tcplen = (tcp -> th_off) * 4;
		if ((tcplen < 20) || ((14 + iplen + tcplen) > header -> caplen)) continue;


		int payloadlen = header -> caplen - (14 + iplen + tcplen);
		int printlen = (payloadlen > 20) ? 20 : payloadlen;
		const u_char* payload = packet + 14 + iplen + tcplen;
		
		printf("ETH src MAC: ");
		for (int i = 0; i < 6; i++){
			printf("%02x", eth -> ether_shost[i]);
			if (i != 5) printf(":");
		}
		printf("\n");
		printf("ETH dst MAC: ");
		for (int i = 0; i < 6; i++){
			printf("%02x", eth -> ether_dhost[i]);
			if (i != 5) printf(":");
		}
		printf("\n");

		printf("IP src ip: %s\n", inet_ntoa(ip -> ip_src));
		printf("IP dst ip: %s\n", inet_ntoa(ip -> ip_dst));

		printf("TCP src port: %u\n", ntohs(tcp -> th_sport));
		printf("TCP dst port: %u\n", ntohs(tcp -> th_dport));

		printf("Payload: ");
		for (int i = 0; i < printlen; i++) {
			printf("%02x", payload[i]);
		}
		printf("\n");



	}

	pcap_close(pcap);
}

