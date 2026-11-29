/*
 * Copyright 2009      Luc Verhaegen <libv@skynet.be>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2, or (at your option)
 * any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; see the file COPYING.  If not, write to
 * the Free Software Foundation, 675 Mass Ave, Cambridge, MA 02139, USA.
 */

#ifndef BIOS_EXTRACT_H
#define BIOS_EXTRACT_H

#define Bool int
#define FALSE 0
#define TRUE  1

#if !defined(le32toh) || !defined(le16toh) || !defined(be32toh) || !defined(le32toh)
#if BYTE_ORDER == LITTLE_ENDIAN
#define le32toh(x) (x)
#define le16toh(x) (x)
#define be32toh(x) bswap_32(x)
#define be16toh(x) bswap_16(x)
#else
#include <byteswap.h>
#define le32toh(x) bswap_32(x)
#define le16toh(x) bswap_16(x)
#define be32toh(x) (x)
#define be16toh(x) (x)
#endif
#endif

/* bios_extract.c */
unsigned char *MMapOutputFile(char *filename, int size);
extern unsigned char *remainder_buf;
void InitRemainder(unsigned char *BIOSImage, int BIOSLength);
void SetRemainder(uint32_t Offset, uint32_t Length, int val);
int SaveRemainder(unsigned char *BIOSImage);

int main(int argc, char *argv[]);

/* ami.c */
Bool AMI940725Extract(unsigned char *BIOSImage, int BIOSLength, int BIOSOffset,
		      uint32_t Offset1, uint32_t Offset2);
Bool AMI941010Extract(unsigned char *BIOSImage, int BIOSLength, int BIOSOffset,
		      uint32_t Offset1, uint32_t Offset2);
Bool AMI95Extract(unsigned char *BIOSImage, int BIOSLength, int BIOSOffset,
		  uint32_t Offset1, uint32_t Offset2);
Bool AFUDOSExtract(unsigned char *BIOSImage, int BIOSLength, int BIOSOffset,
		   uint32_t Offset1, uint32_t Offset2);

/* phoenix.c */
Bool PhoenixExtract(unsigned char *BIOSImage, int BIOSLength, int BIOSOffset,
		    uint32_t Offset1, uint32_t Offset2);
Bool CompaqExtract(unsigned char *BIOSImage, int BIOSLength, int BIOSOffset,
		   uint32_t Offset1, uint32_t Offset2);
void PhoenixBCD6F1Decode(unsigned char *PackedBuffer, int PackedBufferSize,
			 unsigned char *OutputBuffer, int OutputBufferSize);

/* award.c */
Bool AwardExtract(unsigned char *BIOSImage, int BIOSLength, int BIOSOffset,
		  uint32_t Offset1, uint32_t Offset2);

/* systemsoft.c */
Bool SystemSoftExtract(unsigned char *BIOSImage, int BIOSLength, int BIOSOffset,
		       uint32_t Offset1, uint32_t Offset2);

/* ldb.c */
Bool LdbExtract(unsigned char *BIOSImage, int BIOSLength, int BIOSOffset,
		uint32_t Offset1, uint32_t Offset2);

Bool IBMThinkPadExtract(unsigned char *BIOSImage, int BIOSLength);

#endif				/* BIOS_EXTRACT_H */
