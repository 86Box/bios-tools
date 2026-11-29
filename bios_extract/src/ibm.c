/*
 * IBM ThinkPad BIOS images, made of 128 KB blocks mapped at E000-FFFF, each
 * starting with a table of modules, most of which are LH5 compressed:
 *
 * Table entry (repeated until the first module, or an invalid entry):
 *   u16 offset, u16 segment (E000 or F000), u32 size
 * Compressed module (at segment:offset within the block):
 *   u32 compressed size (size - 8), u32 decompressed size, LH5 data
 *
 * Observed on the ThinkPad 380Z (IGETxxWW).
 */

#define _GNU_SOURCE 1		/* for memmem */

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#include "compat.h"
#include "bios_extract.h"
#include "lh5_extract.h"

#define IBMTP_BLOCK_SIZE	0x20000
#define IBMTP_MAX_ENTRIES	8
#define IBMTP_MAX_MODULE	0x100000

Bool
IBMThinkPadExtract(unsigned char *BIOSImage, int BIOSLength)
{
	int block, entry, table_length, modules = 0;
	uint16_t offset, segment;
	uint32_t size, packed_size, unpacked_size, position;
	unsigned char *Buffer;
	char filename[64];
	int ret;

	/* Check for a whole number of blocks and an IBM copyright. */
	if ((BIOSLength < IBMTP_BLOCK_SIZE) || (BIOSLength % IBMTP_BLOCK_SIZE))
		return FALSE;
	if (!memmem(BIOSImage, BIOSLength, "COPYRIGHT IBM CORPORATION", 25))
		return FALSE;

	for (block = 0; block < BIOSLength; block += IBMTP_BLOCK_SIZE) {
		/* The table ends where the first module begins, unless the
		   first module is uncompressed code which includes the table. */
		table_length = le16toh(*((uint16_t *) (BIOSImage + block)));
		if ((table_length == 0) || (table_length > (IBMTP_MAX_ENTRIES * 8)))
			table_length = IBMTP_MAX_ENTRIES * 8;

		for (entry = 0; entry < table_length; entry += 8) {
			offset = le16toh(*((uint16_t *) (BIOSImage + block + entry)));
			segment = le16toh(*((uint16_t *) (BIOSImage + block + entry + 2)));
			size = le32toh(*((uint32_t *) (BIOSImage + block + entry + 4)));

			/* Skip blank entries, and stop on invalid ones. */
			if (!offset && !segment && !size)
				continue;
			if (((segment != 0xE000) && (segment != 0xF000)) || (size < 8) || (size > IBMTP_BLOCK_SIZE))
				break;

			/* Locate module, which must be within the block. */
			position = block + ((segment - 0xE000) << 4) + offset;
			if ((position + size) > (uint32_t) (block + IBMTP_BLOCK_SIZE))
				break;

			/* Skip uncompressed modules, which stay in the remainder. */
			packed_size = le32toh(*((uint32_t *) (BIOSImage + position)));
			unpacked_size = le32toh(*((uint32_t *) (BIOSImage + position + 4)));
			if ((packed_size != (size - 8)) || (unpacked_size == 0) || (unpacked_size > IBMTP_MAX_MODULE))
				continue;

			/* Announce detection on the first module. */
			if (!modules) {
				printf("Found IBM ThinkPad BIOS.\n");
				InitRemainder(BIOSImage, BIOSLength);
			}

			/* Decompress module. */
			snprintf(filename, sizeof(filename), "ibmtp_%05X_%04X_%04X.rom", position, segment, offset);
			Buffer = MMapOutputFile(filename, unpacked_size);
			if (!Buffer)
				return FALSE;
			ret = LH5Decode(BIOSImage + position + 8, packed_size, Buffer, unpacked_size);
			munmap(Buffer, unpacked_size);
			if (ret == -1) {
				fprintf(stderr, "Error: Failed to decompress module at 0x%05X\n", position);
				unlink(filename);
				continue;
			}

			printf("0x%05X (%6d bytes)   ->   %s\t(%d bytes)\n", position, packed_size, filename, unpacked_size);
			SetRemainder(position, size, FALSE);
			modules++;
		}
	}

	if (!modules)
		return FALSE;

	SaveRemainder(BIOSImage);
	free(remainder_buf);
	remainder_buf = NULL;
	return TRUE;
}
