// SPDX-License-Identifier: AGPL-3.0-only
//
// See appinfo_shards.hpp for the layout.

#include "appinfo_shards.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace AppInfoShards
{

namespace
{

template <typename T>
T readLE(const uint8_t* p)
{
	T v;
	std::memcpy(&v, p, sizeof(T));
	return v;
}

template <typename T>
void writeLE(std::vector<uint8_t>& out, T v)
{
	const auto* p = reinterpret_cast<const uint8_t*>(&v);
	out.insert(out.end(), p, p + sizeof(T));
}

uint32_t fmix32(uint32_t h)
{
	h ^= h >> 16;
	h *= 0x85ebca6bu;
	h ^= h >> 13;
	h *= 0xc2b2ae35u;
	h ^= h >> 16;
	return h;
}

const std::array<uint32_t, 256>& crcTable()
{
	static const auto table = [] {
		std::array<uint32_t, 256> t{};
		for (uint32_t i = 0; i < 256; ++i)
		{
			uint32_t c = i;
			for (int k = 0; k < 8; ++k)
				c = (c & 1u) ? (0xedb88320u ^ (c >> 1)) : (c >> 1);
			t[i] = c;
		}
		return t;
	}();
	return table;
}

// Constant filler after the type, parent and flag words of the info tail.
constexpr uint8_t TAIL_FILLER[15] = {0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                     0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00};

namespace KvType
{
	constexpr uint8_t Object = 0, String = 1, Int32 = 2, Float32 = 3,
	                  Pointer = 4, Wide = 5, Color = 6, UInt64 = 7, End = 8,
	                  Int64 = 10, AltEnd = 11;
}

bool describeObject(const uint8_t* kv, size_t size, size_t& pos,
                    const StringTable& table, unsigned depth,
                    std::vector<std::string>& path, std::string& commonType,
                    uint32_t& dlcFor)
{
	if (depth > 64) return false;
	while (pos < size)
	{
		const uint8_t type = kv[pos++];
		if (type == KvType::End || type == KvType::AltEnd) return true;
		if (size - pos < 4) return false;
		const uint32_t keyIndex = readLE<uint32_t>(kv + pos);
		pos += 4;
		if (keyIndex >= table.strings.size()) return false;
		const std::string& key = table.strings[keyIndex];

		if (type == KvType::Object)
		{
			path.push_back(key);
			if (!describeObject(kv, size, pos, table, depth + 1, path,
			                    commonType, dlcFor))
				return false;
			path.pop_back();
			continue;
		}

		const bool inCommon = path.size() == 2 && path[0] == "appinfo" &&
		                      path[1] == "common";
		const bool inExtended = path.size() == 2 && path[0] == "appinfo" &&
		                        path[1] == "extended";
		switch (type)
		{
		case KvType::String:
		{
			const void* nul = std::memchr(kv + pos, 0, size - pos);
			if (!nul) return false;
			const auto* end = static_cast<const uint8_t*>(nul);
			const std::string value(reinterpret_cast<const char*>(kv + pos),
			                        static_cast<size_t>(end - (kv + pos)));
			pos = static_cast<size_t>(end - kv) + 1;
			if (inCommon && key == "type") commonType = value;
			if (inExtended && key == "dlcforappid")
				dlcFor = static_cast<uint32_t>(std::strtoul(value.c_str(), nullptr, 10));
			break;
		}
		case KvType::Int32:
		case KvType::Float32:
		case KvType::Pointer:
		case KvType::Color:
			if (size - pos < 4) return false;
			if (inExtended && key == "dlcforappid" && type == KvType::Int32)
				dlcFor = readLE<uint32_t>(kv + pos);
			pos += 4;
			break;
		case KvType::UInt64:
		case KvType::Int64:
			if (size - pos < 8) return false;
			pos += 8;
			break;
		default:
			return false;  // wide strings and unknown types: not worth guessing
		}
	}
	return false;
}

}  // namespace

uint32_t shardIndexOf(uint32_t appid)
{
	return fmix32(appid) & 0xffu;
}

std::string shardFileName(uint32_t index)
{
	char name[32];
	std::snprintf(name, sizeof(name), "appinfo_%02x.vdf", index & 0xffu);
	return name;
}

uint32_t crc32(const uint8_t* data, size_t size)
{
	const auto& table = crcTable();
	uint32_t c = 0xffffffffu;
	for (size_t i = 0; i < size; ++i)
		c = table[(c ^ data[i]) & 0xffu] ^ (c >> 8);
	return c ^ 0xffffffffu;
}

uint32_t StringTable::internStringIndex(const std::string& s)
{
	const auto it = stringIndex.find(s);
	if (it != stringIndex.end()) return it->second;
	const auto idx = static_cast<uint32_t>(strings.size());
	strings.push_back(s);
	stringIndex.emplace(s, idx);
	return idx;
}

uint32_t Record::changeNumber() const
{
	return info.size() >= 4 ? readLE<uint32_t>(info.data()) : 0u;
}

const uint8_t* Record::picsSha() const
{
	return info.data() + 17;  // after change, updated, token, flag byte
}

bool parse(const std::vector<uint8_t>& bytes, uint32_t expectedIndex,
           Shard& out, std::string& err)
{
	if (bytes.size() < HEADER_BYTES)
	{
		err = "shard shorter than its header";
		return false;
	}
	const uint8_t* p = bytes.data();
	if (readLE<uint32_t>(p) != MAGIC)
	{
		err = "unsupported shard magic";
		return false;
	}
	const uint32_t universe = readLE<uint32_t>(p + 4);
	const uint32_t index = readLE<uint32_t>(p + 8);
	const uint32_t count = readLE<uint32_t>(p + 12);
	const uint32_t appCount = readLE<uint32_t>(p + 16);
	const uint32_t recordBytes = readLE<uint32_t>(p + 20);
	const uint32_t stringCount = readLE<uint32_t>(p + 24);
	const uint32_t stringBytes = readLE<uint32_t>(p + 28);
	const uint32_t blobBytes = readLE<uint32_t>(p + 32);
	if (count != SHARD_COUNT || index != expectedIndex)
	{
		err = "shard index or count does not match its file";
		return false;
	}
	if (static_cast<uint64_t>(HEADER_BYTES) + recordBytes + stringBytes +
	        blobBytes != bytes.size())
	{
		err = "shard length does not match its header";
		return false;
	}
	if (readLE<uint32_t>(p + 40) != crc32(p, 40))
	{
		err = "shard header checksum mismatch";
		return false;
	}
	if (readLE<uint32_t>(p + 36) !=
	    crc32(p + HEADER_BYTES, static_cast<size_t>(recordBytes) + stringBytes))
	{
		err = "shard body checksum mismatch";
		return false;
	}

	Shard shard;
	shard.index = index;
	shard.universe = universe;

	const uint8_t* rec = p + HEADER_BYTES;
	const uint8_t* recEnd = rec + recordBytes;
	const uint8_t* blobs = recEnd + stringBytes;
	uint64_t nextBlob = 0;
	while (rec < recEnd)
	{
		if (static_cast<size_t>(recEnd - rec) < 16)
		{
			err = "truncated record header";
			return false;
		}
		Record r;
		r.appid = readLE<uint32_t>(rec);
		const uint32_t blobOffset = readLE<uint32_t>(rec + 4);
		const uint32_t blobSize = readLE<uint32_t>(rec + 8);
		const uint32_t infoBytes = readLE<uint32_t>(rec + 12);
		rec += 16;
		if (infoBytes < INFO_FIXED_BYTES ||
		    infoBytes > static_cast<size_t>(recEnd - rec))
		{
			err = "record info size out of range";
			return false;
		}
		if (blobOffset != nextBlob || blobSize <= BLOB_SHA_BYTES ||
		    static_cast<uint64_t>(blobOffset) + blobSize > blobBytes)
		{
			err = "blobs are not contiguous";
			return false;
		}
		if (!shard.records.empty() && r.appid <= shard.records.back().appid)
		{
			err = "records are not strictly ascending";
			return false;
		}
		r.info.assign(rec, rec + infoBytes);
		r.blob.assign(blobs + blobOffset, blobs + blobOffset + blobSize);
		nextBlob += blobSize;
		rec += infoBytes;
		shard.records.push_back(std::move(r));
	}
	if (nextBlob != blobBytes || shard.records.size() != appCount)
	{
		err = "record table does not account for the whole shard";
		return false;
	}

	const uint8_t* s = recEnd;
	const uint8_t* sEnd = s + stringBytes;
	for (uint32_t i = 0; i < stringCount; ++i)
	{
		const void* nul = s < sEnd ? std::memchr(s, 0, static_cast<size_t>(sEnd - s))
		                           : nullptr;
		if (!nul)
		{
			err = "string table is truncated";
			return false;
		}
		const auto* end = static_cast<const uint8_t*>(nul);
		std::string str(reinterpret_cast<const char*>(s),
		                static_cast<size_t>(end - s));
		shard.table.stringIndex.emplace(str, i);
		shard.table.strings.push_back(std::move(str));
		s = end + 1;
	}
	if (s != sEnd)
	{
		err = "string table has trailing bytes";
		return false;
	}

	out = std::move(shard);
	return true;
}

std::vector<uint8_t> serialize(const Shard& shard)
{
	std::vector<uint8_t> records;
	std::vector<uint8_t> blobs;
	for (const Record& r : shard.records)
	{
		writeLE<uint32_t>(records, r.appid);
		writeLE<uint32_t>(records, static_cast<uint32_t>(blobs.size()));
		writeLE<uint32_t>(records, static_cast<uint32_t>(r.blob.size()));
		writeLE<uint32_t>(records, static_cast<uint32_t>(r.info.size()));
		records.insert(records.end(), r.info.begin(), r.info.end());
		blobs.insert(blobs.end(), r.blob.begin(), r.blob.end());
	}
	std::vector<uint8_t> strings;
	for (const std::string& s : shard.table.strings)
	{
		strings.insert(strings.end(), s.begin(), s.end());
		strings.push_back(0);
	}

	std::vector<uint8_t> out;
	out.reserve(HEADER_BYTES + records.size() + strings.size() + blobs.size());
	writeLE<uint32_t>(out, MAGIC);
	writeLE<uint32_t>(out, shard.universe);
	writeLE<uint32_t>(out, shard.index);
	writeLE<uint32_t>(out, SHARD_COUNT);
	writeLE<uint32_t>(out, static_cast<uint32_t>(shard.records.size()));
	writeLE<uint32_t>(out, static_cast<uint32_t>(records.size()));
	writeLE<uint32_t>(out, static_cast<uint32_t>(shard.table.strings.size()));
	writeLE<uint32_t>(out, static_cast<uint32_t>(strings.size()));
	writeLE<uint32_t>(out, static_cast<uint32_t>(blobs.size()));

	std::vector<uint8_t> body = records;
	body.insert(body.end(), strings.begin(), strings.end());
	writeLE<uint32_t>(out, crc32(body.data(), body.size()));
	writeLE<uint32_t>(out, crc32(out.data(), out.size()));

	out.insert(out.end(), body.begin(), body.end());
	out.insert(out.end(), blobs.begin(), blobs.end());
	return out;
}

const Record* findRecord(const Shard& shard, uint32_t appid)
{
	const auto it = std::lower_bound(
		shard.records.begin(), shard.records.end(), appid,
		[](const Record& r, uint32_t id) { return r.appid < id; });
	return (it != shard.records.end() && it->appid == appid) ? &*it : nullptr;
}

bool upsertRecord(Shard& shard, Record record)
{
	const auto it = std::lower_bound(
		shard.records.begin(), shard.records.end(), record.appid,
		[](const Record& r, uint32_t id) { return r.appid < id; });
	if (it != shard.records.end() && it->appid == record.appid)
	{
		*it = std::move(record);
		return true;
	}
	shard.records.insert(it, std::move(record));
	return false;
}

std::vector<uint8_t> buildInfo(uint32_t changeNumber, uint32_t lastUpdated,
                               const uint8_t sha[20], uint32_t typeFlags,
                               uint32_t parentAppid)
{
	std::vector<uint8_t> info;
	info.reserve(INFO_DEFAULT_BYTES);
	writeLE<uint32_t>(info, changeNumber);
	writeLE<uint32_t>(info, lastUpdated);
	writeLE<uint64_t>(info, 0);  // no PICS token: the app is not owned
	info.push_back(0);
	info.insert(info.end(), sha, sha + 20);
	writeLE<uint32_t>(info, typeFlags);
	writeLE<uint32_t>(info, parentAppid);
	writeLE<uint32_t>(info, 0);
	info.insert(info.end(), TAIL_FILLER, TAIL_FILLER + sizeof(TAIL_FILLER));
	return info;
}

uint32_t typeFlagsFor(const std::string& t)
{
	// Values observed in a real cache, matched against common/type.
	if (t == "Game" || t == "game") return 0x1;
	if (t == "Application") return 0x2;
	if (t == "Tool") return 0x4;
	if (t == "Demo") return 0x8;
	if (t == "DLC") return 0x20;
	if (t == "Config") return 0x100;
	if (t == "Music") return 0x2000;
	if (t == "Beta") return 0x10000;
	return 0;
}

bool describeKv(const uint8_t* kv, size_t size, const StringTable& table,
                std::string& commonType, uint32_t& dlcForAppid)
{
	commonType.clear();
	dlcForAppid = 0;
	size_t pos = 0;
	std::vector<std::string> path;
	if (!describeObject(kv, size, pos, table, 0, path, commonType, dlcForAppid))
		return false;
	return pos == size;
}

}  // namespace AppInfoShards
