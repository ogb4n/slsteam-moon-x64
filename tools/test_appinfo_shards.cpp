// Tests for the sharded appinfo format.  Synthetic cases always run; the
// real-cache cases run when APPINFO_SHARDS_DIR points at a directory holding
// copies of appinfo_00.vdf ... appinfo_ff.vdf (never the live ones).

#include "../src/feats/appinfo_shards.hpp"

#include <openssl/sha.h>

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using namespace AppInfoShards;

namespace
{

std::vector<uint8_t> readFile(const std::string& path)
{
	std::ifstream in(path, std::ios::binary);
	return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void appendStr(std::vector<uint8_t>& v, const std::string& s)
{
	v.insert(v.end(), s.begin(), s.end());
	v.push_back(0);
}

void appendKey(std::vector<uint8_t>& v, uint8_t type, uint32_t key)
{
	v.push_back(type);
	const auto* p = reinterpret_cast<const uint8_t*>(&key);
	v.insert(v.end(), p, p + 4);
}

// sha1 prefix + KV: appinfo { common { type = <type> } }
std::vector<uint8_t> makeBlob(StringTable& t, const std::string& type)
{
	std::vector<uint8_t> kv;
	appendKey(kv, 0, t.internStringIndex("appinfo"));
	appendKey(kv, 0, t.internStringIndex("common"));
	appendKey(kv, 1, t.internStringIndex("type"));
	appendStr(kv, type);
	kv.push_back(8);
	kv.push_back(8);
	kv.push_back(8);
	std::vector<uint8_t> blob(20);
	SHA1(kv.data(), kv.size(), blob.data());
	blob.insert(blob.end(), kv.begin(), kv.end());
	return blob;
}

Record makeRecord(Shard& s, uint32_t appid, uint32_t change, const std::string& type)
{
	uint8_t sha[20] = {};
	sha[0] = static_cast<uint8_t>(appid);
	Record r;
	r.appid = appid;
	r.info = buildInfo(change, 0, sha, typeFlagsFor(type), 0);
	r.blob = makeBlob(s.table, type);
	return r;
}

void testPrimitives()
{
	const char* check = "123456789";
	assert(crc32(reinterpret_cast<const uint8_t*>(check), 9) == 0xcbf43926u);
	assert(shardIndexOf(0) == 0);
	assert(shardIndexOf(1) == 183);
	assert(shardIndexOf(570) == 239);
	assert(shardIndexOf(397540) == 114);
	assert(shardFileName(10) == "appinfo_0a.vdf");
	assert(shardFileName(255) == "appinfo_ff.vdf");
	assert(typeFlagsFor("Game") == 1 && typeFlagsFor("DLC") == 0x20);
}

void testSyntheticRoundTrip()
{
	Shard s;
	s.index = shardIndexOf(397540);
	s.universe = 1;
	upsertRecord(s, makeRecord(s, 900, 5, "Game"));
	upsertRecord(s, makeRecord(s, 397540, 7, "Game"));
	upsertRecord(s, makeRecord(s, 100, 3, "Tool"));
	assert(s.records.size() == 3);
	assert(s.records[0].appid == 100 && s.records[1].appid == 900 && s.records[2].appid == 397540);

	const auto bytes = serialize(s);
	Shard back;
	std::string err;
	assert(parse(bytes, s.index, back, err));
	assert(back.records.size() == 3 && back.table.strings == s.table.strings);
	assert(serialize(back) == bytes);

	// Replacing keeps order and count; the new blob lands where the old was.
	Record again = makeRecord(back, 397540, 8, "Game");
	assert(upsertRecord(back, again));
	assert(back.records.size() == 3);
	assert(findRecord(back, 397540)->changeNumber() == 8);
	Shard reparsed;
	assert(parse(serialize(back), s.index, reparsed, err));
	assert(findRecord(reparsed, 397540)->changeNumber() == 8);
	assert(findRecord(reparsed, 12345) == nullptr);

	std::string type;
	uint32_t parent = 99;
	const Record* r = findRecord(reparsed, 100);
	assert(describeKv(r->blob.data() + 20, r->blob.size() - 20, reparsed.table,
	                  type, parent));
	assert(type == "Tool" && parent == 0);
}

void testRejectsDamage()
{
	Shard s;
	s.index = 7;
	upsertRecord(s, makeRecord(s, 1, 1, "Game"));
	const auto good = serialize(s);
	Shard out;
	std::string err;
	assert(parse(good, 7, out, err));
	assert(!parse(good, 8, out, err));  // wrong file for this index

	auto bad = good;
	bad[HEADER_BYTES + 3] ^= 1;  // inside the records region: body crc
	assert(!parse(bad, 7, out, err));
	bad = good;
	bad[20] ^= 1;  // header field: header crc
	assert(!parse(bad, 7, out, err));
	bad = good;
	bad.push_back(0);  // length no longer matches
	assert(!parse(bad, 7, out, err));
	bad = good;
	bad.back() ^= 1;  // blob bytes are not covered by a crc, still parses
	assert(parse(bad, 7, out, err));
	assert(!parse(std::vector<uint8_t>(10), 0, out, err));
}

void testRealCache(const std::string& dir)
{
	size_t apps = 0, dlcWithParent = 0, games = 0;
	for (uint32_t i = 0; i < SHARD_COUNT; ++i)
	{
		const auto bytes = readFile(dir + "/" + shardFileName(i));
		Shard shard;
		std::string err;
		if (!parse(bytes, i, shard, err))
		{
			std::fprintf(stderr, "%s: %s\n", shardFileName(i).c_str(), err.c_str());
			std::abort();
		}
		assert(serialize(shard) == bytes);  // lossless, byte for byte

		for (const Record& r : shard.records)
		{
			++apps;
			assert(shardIndexOf(r.appid) == i);
			uint8_t sha[20];
			SHA1(r.blob.data() + 20, r.blob.size() - 20, sha);
			assert(std::memcmp(sha, r.blob.data(), 20) == 0);

			std::string type;
			uint32_t parent = 0;
			assert(describeKv(r.blob.data() + 20, r.blob.size() - 20, shard.table,
			                  type, parent));
			if (r.info.size() == INFO_DEFAULT_BYTES)
			{
				uint32_t flags;
				std::memcpy(&flags, r.info.data() + INFO_FIXED_BYTES, 4);
				if (type == "Game") { ++games; assert(flags == 1); }
				if (type == "DLC" && parent != 0)
				{
					uint32_t p;
					std::memcpy(&p, r.info.data() + INFO_FIXED_BYTES + 4, 4);
					if (p == parent) ++dlcWithParent;
				}
			}
		}

		// A fresh record added to a real shard must survive a round trip.
		const uint32_t fresh = 4000000000u - i;  // far from real appids
		Shard copy = shard;
		Record rec;
		rec.appid = fresh;
		rec.info = buildInfo(1, 0, shard.records.empty() ? std::vector<uint8_t>(20).data()
		                                                 : shard.records[0].picsSha(),
		                     1, 0);
		rec.blob = makeBlob(copy.table, "Game");
		assert(!upsertRecord(copy, rec));
		Shard again;
		assert(parse(serialize(copy), i, again, err));
		assert(again.records.size() == shard.records.size() + 1);
		assert(findRecord(again, fresh) != nullptr);
	}
	std::printf("real cache: %zu apps, %zu games, %zu dlc with parent\n", apps, games,
	            dlcWithParent);
	assert(apps > 0);
}

}  // namespace

int main()
{
	testPrimitives();
	testSyntheticRoundTrip();
	testRejectsDamage();
	if (const char* dir = std::getenv("APPINFO_SHARDS_DIR"))
		testRealCache(dir);
	else
		std::puts("APPINFO_SHARDS_DIR unset: real-cache cases skipped");
	std::puts("appinfo shards: ok");
	return 0;
}
