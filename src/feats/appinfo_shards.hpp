// SPDX-License-Identifier: AGPL-3.0-only
//
// Sharded appinfo cache (`<Steam>/appcache/appinfo/appinfo_XX.vdf`), the layout
// written by the steamrt64 client since December 2026.  Pure format code: no
// I/O, no logging, so it can be tested on bytes alone.
//
// One shard (little-endian):
//
//   header, 44 bytes:
//     u32 magic = 0x0756442a        u32 universe
//     u32 shard index               u32 shard count (256)
//     u32 app count                 u32 records bytes
//     u32 string count              u32 string bytes
//     u32 blob bytes
//     u32 crc32(records + strings)  u32 crc32(first 40 header bytes)
//   records (appid ascending), each:
//     u32 appid, u32 blob offset, u32 blob size, u32 F, then F info bytes
//   strings: `string count` NUL-terminated strings, private to the shard
//   blobs, contiguous: sha1(kv)[20] followed by the binary KV, whose keys are
//     u32 indices into THIS shard's string table
//
// shard(appid) = fmix32(appid) & 0xff  (MurmurHash3 finaliser).
//
// info bytes (F is 64 for almost every record, 66..72 for a few):
//     u32 change number, u32 last updated, u64 PICS token, u8 (always 0),
//     sha1[20] of the PICS buffer, then a tail: u32 app-type bitmask,
//     u32 parent appid (DLC only), u32 flag, and constant filler.
// The client verifies both CRCs and the length equation; the layout of the
// tail beyond the type and parent is copied from what Steam itself writes.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace AppInfoShards
{
	constexpr uint32_t MAGIC = 0x0756442au;
	constexpr uint32_t SHARD_COUNT = 256;
	constexpr size_t HEADER_BYTES = 44;
	constexpr size_t INFO_FIXED_BYTES = 37;  // change, updated, token, flag, sha1
	constexpr size_t INFO_DEFAULT_BYTES = 64;
	constexpr size_t BLOB_SHA_BYTES = 20;

	uint32_t shardIndexOf(uint32_t appid);
	std::string shardFileName(uint32_t index);  // appinfo_%02x.vdf
	uint32_t crc32(const uint8_t* data, size_t size);

	// Ordered string table with by-name lookup.  Shared with the v41 reader.
	struct StringTable
	{
		std::vector<std::string> strings;
		std::unordered_map<std::string, uint32_t> stringIndex;

		uint32_t internStringIndex(const std::string& s);
	};

	struct Record
	{
		uint32_t appid = 0;
		std::vector<uint8_t> info;  // F bytes
		std::vector<uint8_t> blob;  // sha1[20] + binary KV

		uint32_t changeNumber() const;
		const uint8_t* picsSha() const;  // 20 bytes
	};

	struct Shard
	{
		uint32_t index = 0;
		uint32_t universe = 1;
		StringTable table;
		std::vector<Record> records;  // strictly ascending by appid
	};

	// Fails on anything it could not write back byte for byte: wrong magic,
	// index or count, bad CRC, length mismatch, unsorted or gapped records.
	bool parse(const std::vector<uint8_t>& bytes, uint32_t expectedIndex,
	           Shard& out, std::string& err);
	std::vector<uint8_t> serialize(const Shard& shard);

	const Record* findRecord(const Shard& shard, uint32_t appid);
	// Insert in order, or replace the record with the same appid.
	// Returns true when a record was replaced.
	bool upsertRecord(Shard& shard, Record record);

	// info bytes for a record this tool creates, shaped like Steam's own.
	std::vector<uint8_t> buildInfo(uint32_t changeNumber, uint32_t lastUpdated,
	                               const uint8_t sha[20], uint32_t typeFlags,
	                               uint32_t parentAppid);

	// Bitmask Steam keeps in the info tail for common/type ("Game" -> 1).
	// Unknown types map to 0.
	uint32_t typeFlagsFor(const std::string& commonType);

	// Reads appinfo/common/type and appinfo/extended/dlcforappid out of a
	// binary KV (the subset Steam and this tool emit: object, string, 32/64-bit
	// numbers).  False when the KV does not parse.
	bool describeKv(const uint8_t* kv, size_t size, const StringTable& table,
	                std::string& commonType, uint32_t& dlcForAppid);
}
