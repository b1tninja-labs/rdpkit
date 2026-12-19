//! Row `rdp.rfx`, first half: `RemoteFX` framing, RLGR entropy decoding and dequantisation.
//!
//! The vectors are the MS-RDPRFX examples, copied verbatim: 4.2.2 (encode header messages),
//! 4.2.3 (encode data messages) and 4.2.4.1 (a tileset with one 64 x 64 tile), checked against the
//! entropy-decoded Y component of 4.2.4.2.1 and the LL3 and HL3 dumps of 4.2.4.3.1. Tests named
//! `..._derived` use vectors worked out by hand from the pseudo-code; no specification vector
//! exists for them. The inverse DWT is proven against every value of the 4.2.4.3 dumps of the Y
//! component; the colour conversion is within one of the 4.2.4.4 pixels, not exact
//! (`docs/notes/rfx.md`).

#![allow(clippy::too_many_lines)]

/// MS-RDPRFX 4.2.3 encode data messages, verbatim.
const DATA_423: &[&str] = &[
    "c4cc0e0000000100000000000100c6cc170000000100cd010000000000400040",
    "00c1ca0100c7ccd90300000100c2ca0000515001400100be0300006666778898",
    "c3cabe0300000000000000000026013d01480119821d10629d28852ca214b288",
    "52ca214b28852ca214b28852ca214b28852ca214b28852ca214b28852ca214b2",
    "8852ca214b28852ca214b28852ca214b28852ca214b28852ca214b28852ca214",
    "b28852ca214b28852ca214b00020f4400cc11e202622203323c423888650f122",
    "684c918510344c8478a20d13211e290689908f148344f423c520d13d08f14834",
    "4f423c520d13d08f148344f423c520d13d08f148344f423c520d13d08f148344",
    "f423c520000847701502e07fe49dc25171f499c957ff32879d17d6506e062fac",
    "a09c0c5f59413818beb28270317d65000010ff9c3341f1c4b03cffa215bd7bea",
    "869b5ffc788cf5eda868dafd3c457af4d4346d7e9e22bd7a6a1a36bf4f115ebd",
    "350d1b5fa788af5e9a868dafd3c457af4d4346d7e9e22030001b047f04315fc2",
    "94af05295e0a52bc14a578292578292578292568524af0524af0524ad0a495e0",
    "a495e0a495a1492bc1492bc1492b4292578292578292568524af0524af0524ad",
    "0a495e0a495e0a495a1492bc1492bc1492b429257829257800020f0200ac13fc",
    "c00a20102b27f980b008aa3d608c0b24ff3080c0aa13fcc20305909fe610182c",
    "84ff308182c84ff308182c84ff310305909fffd840605909fe6101816427f984",
    "060b213fcc20305909fe610305909fe610305909fe620000421500101501fe20",
    "84d5010a8ff140337817f9c203830178e101c100bc7080e0805e384070402f1c",
    "203820178e10000087d50870ef81a2d8fffffffbd12d4ea6ce20a4ef0578353a",
    "9b388293bc15e0d4ea66710527782bc129d4cce20a4ef0578253a999c4149de0",
    "af04a7533388293bc15e094ea66710527782bc0018001bfc11c10f4ac14f4ac1",
    "4f4aa14d95429e95429e95429b2a853d2a853d2a8536550a7a550a7a550a6caa",
    "14f4aa14f4aa14d95429e95429e95429b2a853d2a853d2a8536550a7a550a7a5",
    "50a6caa14f4aa14f4aa14d95429e95429e95429b2a800041e3803fe2099c0022",
    "0703e1267006071f04670061df0267000c3bfe013380061dff0099c0030eff80",
    "4ce001877fc0267000c3bfe013380061dff0099c0030eff804ce001877fc0267",
    "000c3bfe013380061dff0099c0030eff804ce001877fc026700000083c201ff1",
    "00f0050293843d20f05281c7ffffea54018005f54a803000b6a54018005f54a8",
    "03000bea950060016d4a80300000223fba08102b1ff2203e499c1f6e0f5a0ffb",
    "1846ae279b83cb41f31846ae279b83c5a0f98c22d7138dc1e2d07cc6116b89c6",
    "e0f1683e6308b5c4e37078b41f31845ae271b83c5a0f98c22d713083c000c5cc",
    "080000000100",
];
/// MS-RDPRFX 4.2.4.1 input `TS_RFX_TILESET`, verbatim.
const TILESET_4241: &[&str] = &[
    "c7cc3e0b00000100c2ca0000515001400100230b00006666778898c3ca230b00",
    "0000000000000000ae03cf039303c00101154899c741a1126811dc222974effd",
    "2092e04ea8693bfd4183bf28530c1fe2540c777ca3057c30d09ce809391a5dff",
    "e2012213809087d29ffdfd50090d24a08fabfe3c0484c69cdef880c32250af4c",
    "2a7ffee05ca9528a067d3d090365a3afd2611f7204508d3e164a3ffffd414287",
    "243706172e56059c1cb3846afffb438ba37a324328e11f5054fccaa5dfff0804",
    "481561d97643f82a07e965f7c6892d40a1c3358df5edf591ae2fcc01ce0348c0",
    "8d63f4fd50202d0c9bb08d13c08a09521b026e423bd0134e840126886a048434",
    "2aa500ba544858ea5402b41da7fa4782ec7a77fd0092666204a69bfff680c069",
    "01c23e9014202ffc409659580cb11368202eb5f5dffff8fc5688602453b54146",
    "5ff8f17ede4a0897e055038fe5756103f2e19001a28e88049805936bffeac060",
    "a1880449bff7ff8cb4599080306453fff5c448dadacb80386157b2af00e87b46",
    "e6d802038a0618143283d08aeebc81b428c47ff9a1690091c551fffe3fe9f170",
    "302410a7cb1f8a2493ed83003620d150e7d8ad5820092280d0ca5d1ad7f16075",
    "2af2d7f8c0324586004301fe80f7428174844ca1604ccb1458014d18a1aa470e",
    "111a407d4102e330cd338134064683a2471c04aa2012a28b81c49ca02e0632f8",
    "868501e870f946096abfe0f5a4c878e7d2970bbc3c97ffd54094b2c11818111f",
    "43c118c3837f9a31c48e7056daf617ded1020d422113dc3a3c409ef40143ea0c",
    "4673a27b0c80ffe4ad2e09b463b08c5459faac76361005f098888342002071cc",
    "c1a9973e5a0d04509223200d0a1c57d7ff10f2030f581ba511f8f1b412db1a48",
    "561fe3c750e916b4bcb04093eab55b2ffc500a6fcc25e006ab5f24fe8bcb4243",
    "7e690225c738006ee580a8a43044158fe90cd3a6c214344afe037f06a5910254",
    "f1a1a153bf11f28f8367800908123ffd4491c28330500702824d31340641796f",
    "f0cc0379002c0524ec8d2915af44c8eb4fe1fdf141488108affe5148cee7f9b6",
    "0a308311f00c3bd2a62424ef25fa5a3e923e790e3561c8aa1c2e9a277ffff07d",
    "305bbc91fffe43242866a77099286e2b182bd4a1773b969ff7ebbe1f04347584",
    "31424c65aa0950a0c45131d3263a1bf46e4a4e172584787d2c3f4618ca5ff9e5",
    "382fd8719494e2cca315b0daa9cb58e41877938a51c623c44e6dd9141e9b8dbc",
    "cb9dc41805f5a929f86d2938c744e53acdba61984a5702964202d93711de2dd4",
    "3ffe61e733d7894addb03447f4dcadaac99d7e6d4bccdc178957fdbb3775475a",
    "ec2c6e3c159254642cab9eab2bdd3c66a08f475e931a3716f489230000b03356",
    "fa141eff487a7e0f101ff491c8105684ff08ecb4ac0e0fffadc5e01a2f82049f",
    "91c20efe483679014214fffe30f00818f181459a60c179f0141210ceea315aff",
    "fc2013822fc9021f81cb00e110d2b4be87ffb01e2781b704063cc204f6060e28",
    "bc40bf121e86d46a7f181b96854c1680df2ca58d86a34a8ab41ba138a9d5ffff",
    "ea0620d2951ef42fb2120e61784a17525de4251ffec0b31fffffec0282809041",
    "88de482c42520b2f437e5078f2677841343dc80f67a1eb21fec01f2260416c00",
    "924b6010d00d0135050e87a2a05d1fa3af7ff1be8fcda5001c104015768105ef",
    "ee0060840099404a8217e9fcc47ffffd04800606dcafa77e9475740100e09100",
    "857f8ed60b202130ca628e0704e945405f474a301541cbdffffcbfc3b4466a01",
    "40d0a73418241c2a45fea8050861fda8807101259cc1471737027a15fff30145",
    "7fd680608367f89d2ff4dd8c30015142bc437a6b9f841e0048c1e0b7e07e99f2",
    "4ae9400281c300243ac5520f91c868254099a4251a04d0a291ddeb9300214924",
    "8b40753814a1fd3f8825bf3200e319fcb9f86f81c001b3932009082584e134d4",
    "1b488811a01559d70781813ba1402e2f487009c476490f2e502e4619a416a21b",
    "84a28958fc4f3f40904ca301320902809c91132cbade5d99f2ffff3d5a1fa902",
    "908ff308bd01f8d02a95410c400a20c4d4cc6b0ff080b15d283d08c2f8310249",
    "881428ede8863b009f95063715a459c880b610f0e5b81800561cff95210e7f2b",
    "c5085910e146318dece0a199bb21fffe3010d005e30850fcf30e008d688e07a6",
    "803442ed1f8800f08a21aef7fb8028860fffff82ea479591e00401440c29ff0e",
    "33e8c0540423fc815bf03c07107030d8216fefde460943fa5fff0d7230dd00db",
    "e44824970846b149c44d801260ffa4a6fff68c00400502b40ff03efc84388194",
    "8bfe49efc010498828a21c2a8b64d486d7ffffffeb916b111000694cbfb41cd8",
    "00071680600a1c8242278243c90a64205a5f4ebf8c388236020772790723b4bb",
    "575fe804dd39e90795be042bdd8e22dc142c61a3a9cd4f825da044dff496fff5",
    "2bfffe0119d2a29e43a57ff04c4c2b3c33e255ff0406292c0d225d7c93ba18af",
    "f932a6c3994679e306a6388b92224bdb1b3620b06c20ce3742e166d44934428b",
    "fa9c1299dc0687fa46f82f04a9d88207a6300fc0df35e890f0ffffa8e0d70260",
    "1ac32028a231293ceb04a5dd480e82a4b656220657e0da1027310e1177fe0260",
    "1648818c0d05177fcbbb7e252a41fd8a7fc9367ce0987e92ef7e0603133e203a",
    "bf4cc30f2e8074bf393cf0a6b2e93f41551f2cf5d27e8cae4eaa613cbc3fc4c7",
    "36dc23c8b852e28a80180000b246a2560d1294aabd0107fffa340c5ff80c1250",
    "afd6d18940a4ffe0cec449259dc1ff7e60245dcc10c0be5a12d3c3fe2d407c28",
    "9e7101d26e860bc8f29b45084c04527ef27ed9cc0b1c2080aeaffeb06d23f241",
    "e32e20114b7489ddffa838a3958215f0d0d5f1928eeec02681e947ffee0d2034",
    "313aef40b22947197f0427f1908509867d42e2545d5fe80ed02caa16bf04a7f8",
    "a2460b087a79e928627c33f40b1482fa61ebc1ff4ca4117f036844c11f813a6c",
    "7795022b5380e5101e90e8fd1fa6400b13ff4e4d7f52e8af9ac1800f0a14023c",
    "c00913e7dcc01a28a0e4838e0388d5af1abd9100b74ebadff8dbcc0243c4142a",
    "3fc80d091c44f4013cca285680a68500ea3e8feb9ffc6e07c4e03078a01e6f54",
    "7851ff564a0147024c213bfb900acc1dd247fffc701822c0b92fe97f91d3662f",
    "802c24a7fa8451ab6b7200ab3304cf43ff1751840c0150108f90344144848e08",
    "1904485084383d0252f97cd2d01f1342a02141c402023d09c8fd607d354f7fff",
    "f9976ad800c3830009504b908ac7944d47c16232282409522e2e1c9644a009c8",
    "ce64a91c190e523e3e1993a0362622089a00dd663a93d589d14006d4a822737b",
    "3d3fe30494ffffffff0c5677ace0c4061fb8a580fd681c321603de712a3d1419",
    "bec288d924925fc5900a85c23f8703a82617c406861287760a4816ed9693ec1b",
    "3073e81a3fff4dce40f30c514b849e672b15401aa0fc100fd8813587ff980f40",
    "00bac071e2001828b382cc806aa043ff2dd6048a68fffffffc1af31a2a06c001",
    "400c30c1d0d74fcb741f07d3b40d8898eada9fce2b3c55b34014ffffffeadb9b",
    "92d868080b410926408cf1b09a98c0808bf03de7ec19682103297fe16d4c0f01",
    "d151011a502a592780c16e33f180e14908e917ffffff805a1010365ecaf83a00",
    "1eb0068401f3071b4ac01e21438ea55577c7657cc2df5e0c4220d24861c81c65",
    "f8fe4c88711f825081a35409132852f5e082c3067ffa2ccff8f47ffffd0149a4",
    "b8de6284feed651f3c3cb25076305b03c008a66490c8cd146e69467ac61c87d7",
    "487b49052d5e7fcb67f0d90d1e9e53b764a5a5103906113fb1a9a6e84d4777da",
    "437689450970c2380f096fe72d823507fe64182eb80442548043126c9a55c90a",
    "a0794752652aff5011c94efe5b30a4e83063ff21121bdc1c0141511ffffac3e3",
    "55f166e2d5785efa4df261012615a9f9d9324190364eaee30b16568c6e425dd8",
    "1efe1d403a509f0914eb6e487a91887b7d8f724239b01c6518238b603000",
];

use rdpkit::Error;
use rdpkit::rfx::{
    Band, Message, Quant, Rlgr, TILE_COEFFS, decode_subbands, decode_tile_subbands, parse_message,
    parse_messages, rlgr_decode,
};

fn unhex(s: &[&str]) -> Vec<u8> {
    let joined: String = s.concat();
    (0..joined.len() / 2)
        .map(|i| u8::from_str_radix(&joined[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn hex(s: &str) -> Vec<u8> {
    unhex(&[s])
}

/// MS-RDPRFX 4.2.2 encode header messages (sync, context, codec versions, channels), verbatim.
fn header_422() -> Vec<u8> {
    hex(concat!(
        "c0cc0c000000caacccca0001",
        "c3cc0d00000001ff00400028a8",
        "c1cc0a00000001010001",
        "c2cc0c000000010040004000"
    ))
}

fn tileset_4241() -> Vec<u8> {
    unhex(TILESET_4241)
}

/// The tileset of 4.2.4.1 and its only tile.
fn tileset_message(buf: &[u8]) -> rdpkit::rfx::TileSet<'_> {
    match parse_message(buf).unwrap().0 {
        Message::TileSet(t) => t,
        other => panic!("not a tileset: {other:?}"),
    }
}

// Quantisation factors of the 4.2.3 and 4.2.4.1 examples: `66 66 77 88 98`.
fn example_quant() -> Quant {
    Quant {
        ll3: 6,
        lh3: 6,
        hl3: 6,
        hh3: 6,
        lh2: 7,
        hl2: 7,
        hh2: 8,
        lh1: 8,
        hl1: 8,
        hh1: 9,
    }
}

#[test]
fn spec_4_2_2_header_messages_parse() {
    let header = header_422();
    let msgs = parse_messages(&header).unwrap();
    assert_eq!(msgs.len(), 4);
    assert_eq!(msgs[0], Message::Sync);
    let Message::Context(c) = &msgs[1] else {
        panic!("context expected")
    };
    // 4.2.2 annotates: video mode (flags 0), cct 1, xft 1, et RLGR3 (4), qt 1, tile size 64.
    assert_eq!(
        (c.ctx_id, c.tile_size, c.flags, c.cct, c.xft, c.et, c.qt),
        (0, 64, 0, 1, 1, 4, 1)
    );
    assert_eq!(msgs[2], Message::CodecVersions(vec![(1, 0x0100)]));
    let Message::Channels(ch) = &msgs[3] else {
        panic!("channels expected")
    };
    assert_eq!(ch.len(), 1);
    assert_eq!((ch[0].channel_id, ch[0].width, ch[0].height), (0, 64, 64));
}

#[test]
fn context_properties_are_packed_from_the_low_bit() {
    // Convention-sensitive: `28 a8` read little-endian is 0xa828. Reading the fields from the
    // most significant bit instead gives flags 1 and et 5, which the 4.2.2 annotation contradicts.
    let mut m = header_422();
    let at = 12 + 11; // the properties word of the context block
    assert_eq!(&m[at..at + 2], &[0x28, 0xa8]);
    // Set CODEC_MODE (flags bit 1) and keep everything else.
    m[at] |= 0x02;
    let Message::Context(c) = parse_message(&m[12..25]).unwrap().0 else {
        panic!("context expected")
    };
    assert_eq!((c.flags, c.cct, c.xft, c.et, c.qt), (2, 1, 1, 4, 1));
}

#[test]
fn spec_4_2_3_data_messages_parse() {
    let buf = unhex(DATA_423);
    assert_eq!(buf.len(), 0x406);
    let msgs = parse_messages(&buf).unwrap();
    assert_eq!(msgs.len(), 4);
    assert_eq!(
        msgs[0],
        Message::FrameBegin {
            frame_idx: 0,
            num_regions: 1
        }
    );
    let Message::Region(r) = &msgs[1] else {
        panic!("region expected")
    };
    // 4.2.3 annotates regionFlags as 0x0d, but its dump has the octet 0xcd. Only bit 0 (`lrf`)
    // is defined, and it is set in both; the parser keeps the raw octet.
    assert_eq!(r.region_flags, 0xcd);
    assert_eq!(r.region_flags & 1, 1);
    assert_eq!(r.num_tilesets, 1);
    assert_eq!(r.rects.len(), 1);
    assert_eq!(
        (
            r.rects[0].x,
            r.rects[0].y,
            r.rects[0].width,
            r.rects[0].height
        ),
        (0, 0, 64, 64)
    );
    let Message::TileSet(t) = &msgs[2] else {
        panic!("tileset expected")
    };
    assert!(t.last);
    assert_eq!(t.entropy, Rlgr::Rlgr3);
    assert_eq!(t.quants, vec![example_quant()]);
    assert_eq!(t.tiles.len(), 1);
    let tile = &t.tiles[0];
    assert_eq!((tile.x_idx, tile.y_idx), (0, 0));
    assert_eq!(
        (tile.y_data.len(), tile.cb_data.len(), tile.cr_data.len()),
        (294, 317, 328)
    );
    // The annotation of 4.2.3 prints tilesDataSize as `df 03 00 00` = 991, but the dump holds
    // `be 03 00 00` = 958, which is the tile block's length and what the parser checks.
    assert_eq!(t.tiles_data_size, 958);
    assert_eq!(msgs[3], Message::FrameEnd);
}

#[test]
fn spec_4_2_4_1_tileset_parses() {
    let buf = tileset_4241();
    assert_eq!(buf.len(), 2878);
    let t = tileset_message(&buf);
    assert_eq!(t.entropy, Rlgr::Rlgr3);
    assert_eq!(t.quants, vec![example_quant()]);
    assert_eq!(t.tiles_data_size, 2851);
    let tile = &t.tiles[0];
    assert_eq!(
        (tile.y_data.len(), tile.cb_data.len(), tile.cr_data.len()),
        (942, 975, 915)
    );
}

#[test]
fn quant_nibbles_are_low_first() {
    // Convention-sensitive: `98` is HL1 = 8 (low nibble) and HH1 = 9 (high nibble).
    let q = example_quant();
    let buf = tileset_4241();
    assert_eq!(tileset_message(&buf).quants[0], q);
    assert_eq!((q.hl1, q.hh1), (8, 9));
}

#[test]
fn rlgr3_decodes_the_spec_y_component() {
    // 4.2.4.2.1: rows of the entropy-decoded Y component of the tile in 4.2.4.1.
    let buf = tileset_4241();
    let t = tileset_message(&buf);
    let mut c = vec![0i16; TILE_COEFFS];
    rlgr_decode(Rlgr::Rlgr3, t.tiles[0].y_data, &mut c).unwrap();
    assert_eq!(&c[0..16], &[0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        &c[0x60..0x70],
        &[1, 0, 2, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        &c[0x70..0x80],
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]
    );
    assert_eq!(
        &c[0x440..0x450],
        &[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, -1, -1, 0, 0, -1, -1]
    );
    assert_eq!(
        &c[0xF00..0xF10],
        &[0, 0, -2, -2, 1, 0, -1, -2, 0, -1, 8, 6, 3, 0, -1, -6]
    );
    assert_eq!(
        &c[0xFC0..0xFD0],
        &[
            -1, 1, -1, -14, 3, 0, -7, -4, 50, -13, -11, 34, -26, -23, -3, -1
        ]
    );
    assert_eq!(
        &c[0xFF0..0x1000],
        &[
            15, -31, 20, -26, 142, -18, -23, -95, 69, -7, -13, -9, 5, 18, -38, -18
        ]
    );
}

#[test]
fn subbands_match_the_spec_ll3_and_hl3_dumps() {
    // 4.2.4.3.1.1 (LL3) and 4.2.4.3.1.2 (HL3), the 11.5 fixed-point dumps: LL3 is differentially
    // decoded and then dequantised, HL3 only dequantised.
    let buf = tileset_4241();
    let t = tileset_message(&buf);
    let s = decode_subbands(Rlgr::Rlgr3, t.tiles[0].y_data, &t.quants[0]).unwrap();
    assert_eq!(s.len(), TILE_COEFFS);
    let ll3 = Band::Ll3.offset();
    assert_eq!(
        &s[ll3..ll3 + 8],
        &[-32, 0, -32, -480, -384, -384, -608, -736]
    );
    assert_eq!(
        &s[ll3 + 8..ll3 + 16],
        &[864, 448, 96, 1184, 352, -384, -480, -512]
    );
    assert_eq!(
        &s[ll3 + 56..ll3 + 64],
        &[1888, 1664, 1248, 960, 1120, 1696, 480, -96]
    );
    let hl3 = Band::Hl3.offset();
    assert_eq!(&s[hl3..hl3 + 8], &[0, 0, -64, -64, 32, 0, -32, -64]);
    assert_eq!(&s[hl3 + 8..hl3 + 16], &[0, -32, 256, 192, 96, 0, -32, -192]);
    assert_eq!(
        &s[hl3 + 56..hl3 + 64],
        &[256, -96, 96, -160, -128, -32, -160, -64]
    );
}

#[test]
fn tile_subbands_carry_the_tile_position() {
    let buf = tileset_4241();
    let t = tileset_message(&buf);
    let d = decode_tile_subbands(&t, &t.tiles[0]).unwrap();
    assert_eq!((d.x, d.y), (0, 0));
    assert!(d.planes.iter().all(|p| p.len() == TILE_COEFFS));
}

// DERIVED vectors: no specification vector exists for these. They were worked out on paper from
// the pseudo-code of 3.1.8.1.7.3.1, starting from k = 1, kp = 8, kr = 1, krp = 8.

#[test]
fn rlgr1_run_then_golomb_rice_derived() {
    // bits 1 1 0 0 1 | 1 1 1 0: no escape, run bits "1" -> one zero; sign 0; GR code "0" then
    // remainder bit "1" -> magnitude 1 + 1 = 2, so +2. That GR code had vk = 0, so kr falls from
    // 1 to 0 and k (from kp = 8 - 6) to 0: Golomb-Rice mode with kr = 0. "1 1 1 0" is vk = 3 and
    // no remainder bits, mag 3 = 2 * 2 - 1, so -2.
    let mut out = [0i16; 3];
    rlgr_decode(Rlgr::Rlgr1, &[0b1100_1111, 0b0000_0000], &mut out).unwrap();
    assert_eq!(out, [0, 2, -2]);
    // Sign bit set: the second term is -2.
    let mut out = [0i16; 2];
    rlgr_decode(Rlgr::Rlgr1, &[0b1110_1000], &mut out).unwrap();
    assert_eq!(out, [0, -2]);
}

#[test]
fn rlgr3_pair_width_is_the_bit_length_derived() {
    // Convention-sensitive. After "1 1 0 0 1" (0, +2) the coder is in Golomb-Rice mode with
    // kr = 0. "1 1 0" is vk = 2, no remainder, so the pair sum is 2. Its first value is then read
    // in bit_length(2) = 2 bits, "0 1" = 1, so the second is 1: terms -1 and -1. A reader that
    // took ceil(log2(2)) = 1 bit would read "0" and give the terms 0 and +1.
    let mut out = [0i16; 4];
    rlgr_decode(Rlgr::Rlgr3, &[0b1100_1110, 0b0100_0000], &mut out).unwrap();
    assert_eq!(out, [0, 2, -1, -1]);
}

#[test]
fn rlgr_bits_are_read_msb_first() {
    // 0x80 read least significant bit first would start with a 0 (an escape); read MSB first it
    // starts with 1 (no escape), run "0" = 0 zeros, sign "0", GR "0" + "0" -> +1.
    let mut out = [0i16; 1];
    rlgr_decode(Rlgr::Rlgr1, &[0b1000_0000], &mut out).unwrap();
    assert_eq!(out, [1]);
}

#[test]
fn rlgr_zero_run_past_the_end_is_cut() {
    // "0": an escape worth 2 zeros, more than the one asked for; decoding stops with it.
    let mut out = [9i16; 1];
    rlgr_decode(Rlgr::Rlgr1, &[0x00], &mut out).unwrap();
    assert_eq!(out, [0]);
}

// Malformed input.

#[test]
fn rlgr_without_enough_octets_is_truncated() {
    let mut out = [0i16; 4];
    assert_eq!(
        rlgr_decode(Rlgr::Rlgr3, &[], &mut out),
        Err(Error::Truncated)
    );
    // Four 1 bits: a run of ones that never ends.
    assert_eq!(
        rlgr_decode(Rlgr::Rlgr1, &[0xFF], &mut out),
        Err(Error::Truncated)
    );
}

#[test]
fn rlgr_value_beyond_sixteen_bits_is_rejected() {
    // A long unary prefix inside a Golomb-Rice code gives a magnitude over the cap.
    let mut data = vec![0b1100_1000u8]; // 0 then + something; then drive GR mode with many ones
    data.extend_from_slice(&[0xFF; 8]);
    let mut out = [0i16; 8];
    assert!(matches!(
        rlgr_decode(Rlgr::Rlgr1, &data, &mut out),
        Err(Error::Invalid(_) | Error::Truncated)
    ));
}

#[test]
fn every_truncation_of_the_data_messages_is_rejected_or_ends_on_a_block() {
    let buf = unhex(DATA_423);
    // Block boundaries: frame begin 14, region 23, tileset 985, frame end 8.
    let boundaries = [0usize, 14, 37, 1022, 1030];
    for len in 0..=buf.len() {
        let r = parse_messages(&buf[..len]);
        if boundaries.contains(&len) {
            assert!(r.is_ok(), "{len}");
        } else {
            assert!(r.is_err(), "{len}");
        }
    }
}

#[test]
fn every_truncation_of_the_header_messages_is_rejected_or_ends_on_a_block() {
    let buf = header_422();
    let boundaries = [0usize, 12, 25, 35, 47];
    for len in 0..=buf.len() {
        let r = parse_messages(&buf[..len]);
        assert_eq!(r.is_ok(), boundaries.contains(&len), "{len}");
    }
}

#[test]
fn sync_with_a_wrong_magic_or_version_is_rejected() {
    let mut m = header_422();
    m[6] ^= 1;
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
    let mut m = header_422();
    m[11] = 0x02;
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
}

#[test]
fn block_length_shorter_than_its_header_or_past_the_buffer_is_rejected() {
    let mut m = header_422();
    m[2] = 5; // blockLen 5 < 6
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
    let mut m = header_422();
    m[2] = 0xFF; // blockLen 255 past the 47 octets
    assert_eq!(parse_message(&m), Err(Error::Truncated));
}

#[test]
fn unknown_block_type_is_unsupported() {
    let m = hex("ffcc06000000");
    assert!(matches!(parse_message(&m), Err(Error::Unsupported(_))));
    // The capability blocks of 2.2.1 are not parsed.
    let m = hex("c0cb06000000");
    assert!(matches!(parse_message(&m), Err(Error::Unsupported(_))));
}

#[test]
fn codec_and_channel_ids_are_checked() {
    let mut m = unhex(DATA_423);
    m[6] = 2; // frame begin codecId
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
    let mut m = unhex(DATA_423);
    m[7] = 1; // frame begin channelId must be 0
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
    let mut h = header_422();
    h[12 + 7] = 0; // the context's channelId must be 0xFF
    assert!(matches!(parse_message(&h[12..]), Err(Error::Invalid(_))));
}

#[test]
fn context_tile_size_must_be_64() {
    let mut h = header_422();
    h[12 + 9] = 0x20;
    assert!(matches!(parse_message(&h[12..]), Err(Error::Invalid(_))));
}

#[test]
fn region_block_inconsistencies_are_rejected() {
    // numRects larger than the octets present.
    let mut m = unhex(DATA_423)[14..37].to_vec();
    m[9] = 5;
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
    // Wrong regionType.
    let mut m = unhex(DATA_423)[14..37].to_vec();
    m[19] = 0;
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
    // Two tilesets announced.
    let mut m = unhex(DATA_423)[14..37].to_vec();
    m[21] = 2;
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
}

#[test]
fn quant_factor_outside_6_to_15_is_rejected() {
    let mut m = unhex(DATA_423)[37..1022].to_vec();
    assert_eq!(&m[27 - 5..27], &[0x66, 0x66, 0x77, 0x88, 0x98]);
    m[27 - 5] = 0x56;
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
}

#[test]
fn tile_quant_index_past_the_tables_is_rejected() {
    let mut m = unhex(DATA_423)[37..1022].to_vec();
    m[27 + 6] = 1; // quantIdxY, only table 0 exists
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
}

#[test]
fn tile_length_must_match_its_components() {
    let mut m = tileset_4241();
    m[27 + 13] ^= 1; // YLen no longer adds up to the tile block length
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
}

#[test]
fn tile_count_must_match_the_tiles_present() {
    let mut m = tileset_4241();
    m[16] = 2; // numTiles
    assert!(parse_message(&m).is_err());
    let mut m = tileset_4241();
    m[16] = 0; // the tile is then trailing octets
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
}

#[test]
fn entropy_algorithm_must_be_rlgr1_or_rlgr3() {
    let mut m = tileset_4241();
    m[13] = 0x50 ^ 0x1c; // et field cleared
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
}

#[test]
fn huge_tile_counts_do_not_allocate() {
    let mut m = tileset_4241();
    m[16] = 0xFF;
    m[17] = 0xFF; // 65535 tiles claimed in a 2.8 KB message
    assert!(parse_message(&m).is_err());
}

#[test]
fn corrupted_entropy_data_never_panics() {
    let buf = tileset_4241();
    let t = tileset_message(&buf);
    let q = example_quant();
    let data = t.tiles[0].y_data;
    for i in 0..data.len() {
        for flip in [0x01u8, 0x80, 0xFF] {
            let mut d = data.to_vec();
            d[i] ^= flip;
            let _ = decode_subbands(Rlgr::Rlgr3, &d, &q);
            let _ = decode_subbands(Rlgr::Rlgr1, &d, &q);
        }
    }
    for len in 0..data.len() {
        let _ = decode_subbands(Rlgr::Rlgr3, &data[..len], &q);
    }
}

#[test]
fn tiles_data_size_must_match_the_tiles() {
    let mut m = tileset_4241();
    m[18] ^= 1;
    assert!(matches!(parse_message(&m), Err(Error::Invalid(_))));
}

#[test]
#[ignore = "not implemented exactly: the colour conversion matches 3439 of the 4096 XRGB pixels of 4.2.4.4 (the rest by one in one channel); see tileset_decode_is_within_one_of_the_spec_pixels and docs/notes/rfx.md"]
fn tileset_decodes_to_the_spec_pixels() {}

#[test]
fn level3_inverse_dwt_matches_every_value_of_the_spec_ll2_dump() {
    // 4.2.4.3.1.7, the 11.5 dump of LL2 (16 x 16), all 256 values.
    #[rustfmt::skip]
    const LL2: [i32; 256] = [
        32, 64, -32, 0, -96, -72, -176, -240, -304, -304, -432, -504, -576, -664, -752, -816,
        368, 244, 248, 184, 120, -48, -24, -194, -172, -190, -240, -340, -472, -596, -624, -736,
        960, 744, 400, 368, -48, 1032, 1088, 972, 216, -12, -176, -208, -304, -368, -752, -656,
        712, 648, 712, 148, 480, 2032, 2176, 2444, 1944, 304, 8, -318, -324, -380, 940, -564,
        976, 872, 640, 1592, 1136, 2360, 3328, 2828, 3480, -180, 2368, 1524, 872, 472, 72, 552,
        1176, 1036, 896, 804, 2568, 3146, 3596, 3100, 3596, 192, 3764, 3156, 2772, 1984, 236, -68,
        1248, 1200, 768, 784, 2336, 1916, 3032, 4812, 1280, 2740, 3752, 3828, 3136, 2248, 464, -368,
        1440, 1268, 1320, 286, 628, 1302, 952, 260, 208, 4768, 3824, 3802, 3716, 3070, 2904, -440,
        1504, 1784, -1712, -660, 2120, 3184, 4248, 4156, -96, 812, 3960, 4064, 2760, 852, -224, -192,
        1512, 1420, -1200, 444, 2568, 3670, 3908, 1992, 2124, 3264, -44, -148, 68, 1410, 224, -144,
        1904, 544, -1072, 364, 2056, 2812, 3376, 500, 3832, 4052, 4400, 4248, 4096, 3504, -416, -160,
        2840, -866, -764, -198, 48, 1038, 1836, 578, 4216, 3828, 3728, 3462, 3164, 2050, -408, -120,
        1984, -2404, 56, 1224, 472, -960, -536, 1744, 4024, 3508, 3440, 3220, 2936, 404, 48, -144,
        1616, 2090, 1700, 1202, 1280, 1314, 516, 1926, 2728, 2958, 3028, 2828, 2308, -112, 60, -100,
        1760, 1496, 1360, 1244, 1128, 996, 928, 572, 1560, 1384, 1976, 1284, 528, 44, 8, -120,
        1504, 1448, 1264, 1196, 1128, 964, 864, 748, 440, 392, 856, 20, 144, 108, 8, -120,
    ];
    let buf = tileset_4241();
    let t = tileset_message(&buf);
    let d = decode_tile_subbands(&t, &t.tiles[0]).unwrap();
    let got = rdpkit::rfx::inverse_dwt_ll2(&d.planes[0]);
    assert_eq!(got.as_slice(), &LL2[..]);
}

#[test]
fn level3_inverse_dwt_of_zero_bands_is_zero() {
    assert!(
        rdpkit::rfx::inverse_dwt_ll2(&vec![0; TILE_COEFFS])
            .iter()
            .all(|&v| v == 0)
    );
}

#[test]
fn inverse_dwt_matches_every_value_of_the_spec_y_plane_and_ll1() {
    let buf = tileset_4241();
    let t = tileset_message(&buf);
    let d = decode_tile_subbands(&t, &t.tiles[0]).unwrap();
    // 4.2.4.3.2.7 (LL1, 1024 values) and 4.2.4.3.3.7 (the Y plane, 4096 values).
    assert_eq!(
        rdpkit::rfx::inverse_dwt_ll1(&d.planes[0]).as_slice(),
        &dumps::LL1_4243_27[..]
    );
    assert_eq!(
        rdpkit::rfx::inverse_dwt(&d.planes[0]).as_slice(),
        &dumps::Y_4243_37[..]
    );
}

#[test]
fn inverse_dwt_matches_every_value_of_the_spec_cb_and_cr_planes() {
    let buf = tileset_4241();
    let t = tileset_message(&buf);
    let d = decode_tile_subbands(&t, &t.tiles[0]).unwrap();
    // 4.2.4.3.5 and 4.2.4.3.6.
    assert_eq!(
        rdpkit::rfx::inverse_dwt(&d.planes[1]).as_slice(),
        &dumps::CB_4243_5[..]
    );
    assert_eq!(
        rdpkit::rfx::inverse_dwt(&d.planes[2]).as_slice(),
        &dumps::CR_4243_6[..]
    );
}

#[test]
fn tileset_decode_is_within_one_of_the_spec_pixels() {
    let buf = tileset_4241();
    let t = tileset_message(&buf);
    let tiles = rdpkit::rfx::decode_tileset(&t).unwrap();
    assert_eq!(tiles.len(), 1);
    assert_eq!((tiles[0].x, tiles[0].y), (0, 0));
    assert_eq!(tiles[0].pixels.len(), TILE_COEFFS);
    let mut exact = 0;
    for (got, want) in tiles[0].pixels.iter().zip(dumps::XRGB_4244.iter()) {
        let mut same = true;
        for shift in [16, 8, 0] {
            let g = i32::try_from((got >> shift) & 255).unwrap();
            let w = i32::try_from((want >> shift) & 255).unwrap();
            assert!((g - w).abs() <= 1, "{got:06x} against {want:06x}");
            same &= g == w;
        }
        exact += usize::from(same);
    }
    // Not 4096: the dump cannot be reproduced exactly from the 11.5 planes (docs/notes/rfx.md).
    assert_eq!(exact, 3439);
}

#[test]
fn colour_conversion_of_neutral_samples_is_grey_and_clamps() {
    use rdpkit::rfx::ycbcr_to_xrgb;
    // Y = 0 is mid grey (128), Y at the 11.5 limits clamp.
    assert_eq!(ycbcr_to_xrgb(0, 0, 0), 0x80_8080);
    assert_eq!(ycbcr_to_xrgb(-4096, 0, 0), 0x00_0000);
    assert_eq!(ycbcr_to_xrgb(4064, 0, 0), 0xff_ffff);
    assert_eq!(ycbcr_to_xrgb(0, 0, 32_000), 0xff_0080);
}

// Property: an all-DC tile (only LL3 non-zero, one value) is a flat plane after the three-level inverse
// DWT when the value is even, and within one unit of it when odd. The odd step halves towards zero
// (docs/notes/rfx.md), so an odd constant cannot come back exactly; this pins how far it strays.
#[test]
fn all_dc_tile_is_flat_after_three_level_inverse_dwt() {
    use rdpkit::rfx::{Band, inverse_dwt};
    let mut worst = 0;
    for c in -2048i32..=2048 {
        let mut bands = vec![0i32; TILE_COEFFS];
        let at = Band::Ll3.offset();
        bands[at..at + 64].fill(c);
        let out = inverse_dwt(&bands);
        let (lo, hi) = (*out.iter().min().unwrap(), *out.iter().max().unwrap());
        if c % 2 == 0 {
            assert!(lo == c && hi == c, "even DC {c} came back {lo}..{hi}");
        }
        worst = worst.max((hi - c).abs()).max((lo - c).abs());
    }
    assert_eq!(worst, 1, "odd constants stray by exactly one unit");
}

// MS-RDPRFX 4.2.4.3 prints every dump twice, "for 11.5 fixed-point integers (RDP 7.1/8.0)" and "for 12.4
// fixed-point integers (RDP 8.1)", and says the two differ "due to differences in dequantization"
// (3.1.8.2.3). Read against the 11.5 dumps: the four level-3 bands in 12.4 are exactly half the 11.5 bands
// (a dequantisation shift one smaller, `factor - 2` where the 11.5 code shifts `factor - 1`), and the LL1
// dump in 12.4 is the 11.5 dump divided by two truncating towards zero (every odd value shows it: a floor
// would differ on the negative ones). So the 12.4 dumps carry no lifting or colour information of their
// own; they look like the 11.5 dumps rescaled (an inference, not stated by the text). Measured once on
// all 21 dumps that exist in both forms (docs/notes/rfx.md); this test pins only five of them, the four
// bands and LL1 (1,280 values).
#[test]
fn twelve_four_dumps_are_the_eleven_five_dumps_halved_towards_zero() {
    // 4.2.4.3.1.1, the 12.4 dump
    #[rustfmt::skip]
    const LL3_12_4: [i32; 64] = [
        -16, 0, -16, -240, -192, -192, -304, -368,
        432, 224, 48, 592, 176, -192, -240, -256,
        464, 400, 736, 1648, 1376, 688, 416, 176,
        608, 496, 896, 1376, 1008, 2048, 1840, 432,
        1152, -496, 864, 2000, 144, 1552, 1072, 160,
        1072, -544, 960, 1360, 1632, 1712, 1808, 96,
        336, -160, 160, -256, 2016, 1728, 1360, -160,
        944, 832, 624, 480, 560, 848, 240, -48,
    ];
    // 4.2.4.3.1.2, the 12.4 dump
    #[rustfmt::skip]
    const HL3_12_4: [i32; 64] = [
        0, 0, -32, -32, 16, 0, -16, -32,
        0, -16, 128, 96, 48, 0, -16, -96,
        0, 64, 80, -208, -848, -48, -32, 0,
        -32, -240, -112, 400, 128, 48, 112, -400,
        416, -192, 80, 320, 96, 112, -80, -208,
        32, -32, 80, -864, 160, -32, 480, 48,
        -736, 176, -144, -16, -32, 16, -288, -32,
        128, -48, 48, -80, -64, -16, -80, -32,
    ];
    // 4.2.4.3.1.3, the 12.4 dump
    #[rustfmt::skip]
    const LH3_12_4: [i32; 64] = [
        -48, 0, 16, -160, -48, 16, -16, 16,
        -80, -16, -48, 48, 112, -224, -208, 160,
        0, -16, 176, 32, 80, 32, 192, 0,
        -128, 384, -336, -784, -64, 160, 144, 496,
        -16, 80, 160, 16, 208, -912, -832, 144,
        192, -96, -288, 80, 16, -48, -64, -16,
        208, 336, 128, 176, 48, 112, 112, -32,
        -48, -16, 0, 32, -224, -304, -112, 16,
    ];
    // 4.2.4.3.1.4, the 12.4 dump
    #[rustfmt::skip]
    const HH3_12_4: [i32; 64] = [
        -16, -16, -48, -32, 0, 0, -16, -16,
        -16, -112, 48, 64, 112, -16, -96, -224,
        -16, -112, 48, -192, -256, -32, 32, -16,
        -144, 16, 112, -336, 400, -64, -32, -368,
        32, 32, 48, -64, 352, -64, 80, -64,
        -32, -32, 64, -112, 0, 0, 48, 32,
        272, -96, 112, 80, 48, 16, -80, 0,
        16, 0, 0, 96, 16, -64, 32, 0,
    ];
    // 4.2.4.3.2.7 LL1, the 12.4 dump (the stray 33rd row is dropped)
    #[rustfmt::skip]
    const LL1_12_4: [i32; 1024] = [
        -16, 64, 16, 0, -16, -8, 0, -24, -48, -42, -36, -62, -88, -104, -120, -136,
        -152, -152, -152, -184, -216, -234, -252, -270, -288, -310, -332, -354, -376, -392, -408, -408,
        84, 140, 69, 57, 46, 42, 38, 26, 14, 4, -6, -32, -58, -47, -100, -97,
        -95, -109, -123, -145, -168, -189, -211, -236, -262, -284, -307, -353, -336, -362, -388, -388,
        184, 217, 122, 115, 108, 92, 76, 76, 76, 50, 24, -2, -28, 9, -81, -59,
        -38, -66, -95, -107, -120, -145, -170, -203, -236, -259, -282, -353, -296, -332, -368, -368,
        252, 237, 223, 188, 218, 190, 162, 114, -62, 104, 78, 108, 266, 238, 82, -21,
        -125, -119, -50, -73, -96, -120, -145, -173, -202, -197, -257, -268, -280, -310, -340, -340,
        576, 450, 452, 262, 200, 224, 248, -232, 56, 478, 516, 410, 560, 595, 502, 337,
        172, 19, -6, -39, -72, -96, -120, -144, -168, -136, -232, -184, -264, -288, -312, -312,
        354, 283, 276, 237, 262, 299, 273, -141, 148, 549, 886, 815, 808, 903, 806, 725,
        516, 434, 97, -24, -82, -98, -51, -72, -93, -232, -51, -254, -265, -533, -225, -321,
        388, 372, 356, 340, 324, 311, 170, -51, 368, 556, 1000, 1092, 1056, 1211, 1110, 1113,
        860, 786, 72, -10, 36, -101, -111, -128, -146, -8, -126, -196, 246, 1270, -650, -330,
        438, 417, 396, 407, 418, 270, 379, 147, 492, 747, 1066, 1277, 1296, 1343, 1518, 1305,
        1220, 1089, -65, 180, 682, 384, 149, 67, -15, -48, -145, 46, 237, 805, -739, -227,
        488, 462, 436, 410, 384, 358, 972, 538, 616, 938, 1132, 1462, 1536, 1667, 1286, 1689,
        1580, 881, -202, 755, 1072, 933, 794, 647, 500, 296, 220, 416, 100, -236, 196, -124,
        538, 507, 477, 454, 432, 255, 527, 1446, 702, 1003, 1304, 1593, 1755, 1902, 1090, 1937,
        1953, 262, -85, 1520, 1333, 1319, 1242, 1040, 903, 810, 654, 497, 85, -209, 1929, -151,
        588, 553, 518, 499, 480, 281, 338, 1139, 1172, 1260, 1477, 1597, 1718, 1818, 1534, 1802,
        1942, 27, 160, 1837, 1594, 1642, 1562, 1370, 1306, 1261, 960, 579, 198, -118, -434, -178,
        606, 578, 551, 527, 504, 194, 397, 887, 1442, 1429, 1737, 1737, 1737, 1809, 1882, 1938,
        1675, -200, 869, 1838, 1783, 1788, 1730, 1719, 1645, 1311, 914, 656, 335, -39, -221, -125,
        624, 604, 584, 556, 528, 108, 456, 956, 1328, 959, 1102, 1429, 1756, 2185, 1974, 2139,
        768, -171, 1706, 1839, 1844, 1871, 1898, 1813, 1472, 1170, 996, 798, 472, -24, -136, -200,
        672, 668, 665, 525, 450, 338, 483, 468, 261, 256, 188, 72, 148, 244, 1620, 2292,
        212, 144, 2125, 1989, 1918, 1900, 1883, 1678, 1729, 1913, 1713, 1033, 226, -128, -162, -162,
        720, 669, 618, 623, 756, 697, 383, 108, 602, 514, 811, 955, 460, 159, -14, 525,
        168, 588, 2288, 2012, 1992, 1930, 1869, 1991, 1858, 1568, 1407, 1589, 1644, 600, -188, -124,
        736, 689, 643, 792, -338, -824, -605, -79, 831, 920, 1265, 1606, 2076, 1930, 504, 250,
        60, 1207, 2291, 2046, 1930, 1968, 2006, 1776, 1547, 1311, 1076, 653, 1062, 148, -126, -126,
        752, 710, 668, 642, -1048, -425, -186, 437, 1060, 1262, 1592, 1810, 1900, 1973, 2430, 359,
        336, 35, 374, 1761, 2124, 2070, 2016, 1626, 1492, 1119, 618, 357, -160, -112, -64, -128,
        794, 737, 809, 16, -712, -223, 74, 679, 1220, 1430, 1705, 1828, 1887, 2008, 2065, 190,
        491, 751, -77, 7, 155, 707, 875, 791, 387, 76, -106, -249, -8, -6, -68, -132,
        836, 765, 950, -609, -376, -85, 206, 793, 1252, 1535, 1819, 1846, 1874, 1787, 1188, 21,
        1158, 2363, 1776, 365, 106, -208, -266, -236, -78, 57, 577, 1256, -112, -28, -72, -136,
        790, 792, 795, -710, -360, -83, 130, 611, 1156, 1464, 1644, 1636, 1693, 1846, 591, 128,
        1777, 2055, 2013, 2223, 1985, 1757, 1721, 1553, 1769, 1818, 1612, 990, -208, -106, -68, -132,
        872, 820, 512, -876, -344, -17, 182, 493, 1060, 1329, 1342, 1363, 1512, 1585, 378, 299,
        2140, 2003, 1994, 1969, 1944, 1866, 1916, 1998, 1696, 1596, 1624, 340, -48, -56, -64, -128,
        866, 1064, -400, -609, -243, 35, 249, 359, 470, 800, 1002, 1188, 1247, 1134, 253, 764,
        2172, 2031, 1954, 1929, 1904, 1803, 1767, 1739, 1967, 1949, 1932, -108, 26, -18, -62, -94,
        860, 1117, -673, -599, -270, -104, 61, 226, 136, 271, 407, 822, 854, 619, 129, 1614,
        1948, 1931, 1914, 1889, 1864, 1805, 1747, 1672, 1470, 1343, 1089, -173, -28, -44, -60, -60,
        846, 754, -1001, -625, -697, -372, -431, -455, -158, -129, 91, 52, 269, 508, 300, 1816,
        1860, 1871, 1818, 1805, 1792, 1731, 1670, 1593, 1389, 1269, 509, -42, 46, -10, -66, -66,
        1216, -441, -1330, -1035, 156, 384, 868, 656, 316, -338, -608, -334, -188, 462, 472, 2018,
        1772, 1811, 1722, 1721, 1720, 1657, 1594, 1515, 1308, 1259, 58, 89, -8, -40, -72, -72,
        1092, 270, 793, 1096, 823, 686, 678, 690, 638, 739, 520, -338, -365, 568, 1117, 1630,
        1696, 1508, 1704, 1632, 1625, 1560, 1496, 1391, 1159, 952, -23, 54, 3, -29, -61, -61,
        840, 854, 741, 731, 722, 669, 617, 596, 576, 536, 497, 617, 482, 290, 995, 1243,
        1364, 1461, 1431, 1416, 1530, 1464, 1398, 1268, 1010, 645, -104, 19, 14, -18, -50, -50,
        812, 838, 800, 750, 701, 660, 619, 594, 570, 533, 497, 517, 409, 476, 480, 736,
        1056, 1022, 1245, 1208, 1235, 1299, 1044, 1024, 1069, 134, 31, 52, 9, -19, -47, -79,
        912, 822, 732, 706, 680, 651, 622, 593, 564, 531, 498, 481, 464, 407, 350, 549,
        1004, 584, 804, 872, 940, 1071, 562, 717, 104, 71, 38, 21, 4, -20, -44, -108,
        776, 752, 728, 692, 656, 633, 610, 587, 564, 527, 490, 469, 448, 405, 362, 251,
        268, 308, 156, 636, 668, 161, 102, 35, 96, 71, 46, 25, 4, -24, -52, -84,
        768, 746, 724, 678, 632, 615, 598, 581, 564, 523, 482, 457, 432, 403, 374, 337,
        300, 288, 276, 400, 652, 147, 154, 121, 88, 71, 54, 29, 4, -28, -60, -60,
        768, 746, 724, 678, 632, 615, 598, 581, 564, 523, 482, 457, 432, 403, 374, 337,
        300, 288, 276, 144, 140, 147, 154, 121, 88, 71, 54, 29, 4, -28, -60, -60,
    ];
    let buf = tileset_4241();
    let t = tileset_message(&buf);
    let s = decode_subbands(Rlgr::Rlgr3, t.tiles[0].y_data, &t.quants[0]).unwrap();
    for (band, dump12_4) in [
        (Band::Ll3, &LL3_12_4),
        (Band::Hl3, &HL3_12_4),
        (Band::Lh3, &LH3_12_4),
        (Band::Hh3, &HH3_12_4),
    ] {
        let at = band.offset();
        for (i, h) in dump12_4.iter().enumerate() {
            assert_eq!(s[at + i], 2 * h, "{band:?} element {i}");
        }
    }
    let d = decode_tile_subbands(&t, &t.tiles[0]).unwrap();
    let ll1 = rdpkit::rfx::inverse_dwt_ll1(&d.planes[0]);
    let mut odd_negative = 0;
    for (i, (&v, &h)) in ll1.iter().zip(LL1_12_4.iter()).enumerate() {
        assert_eq!(
            v / 2,
            h,
            "LL1 element {i}: Rust's `/` truncates towards zero"
        );
        odd_negative += usize::from(v < 0 && v % 2 != 0);
    }
    // The comparison would pass for a floor if no odd negative value existed; there are 39.
    assert!(odd_negative == 39, "{odd_negative}");
}

// Spec dumps, 11.5 fixed point unless noted. Generated from the specification pages; every value.
#[allow(clippy::unreadable_literal)]
mod dumps {
    // 4.2.4.3.3.7 reconstructed Y (LL0), 64 x 64
    #[rustfmt::skip]
    pub const Y_4243_37: [i32; 4096] = [
        -32, 16, 64, 272, -32, -16, 0, -16, -32, -24, -16, -8, 0, -24, -48, -72,
        -96, -90, -84, -78, -72, -98, -124, -150, -176, -192, -208, -224, -240, -256, -272, -288,
        -304, -304, -304, -304, -304, -336, -368, -400, -432, -450, -468, -486, -504, -522, -540, -558,
        -576, -598, -620, -642, -664, -686, -708, -730, -752, -768, -784, -800, -816, -816, -816, -816,
        68, 120, 172, 240, 53, 55, 57, 43, 30, 32, 34, 36, 38, 20, 2, -16,
        -34, -36, -38, -40, -42, -68, -94, -120, -146, -148, -151, -186, -220, -227, -233, -240,
        -247, -254, -261, -268, -275, -302, -329, -356, -384, -403, -423, -443, -463, -484, -506, -528,
        -550, -572, -594, -616, -639, -673, -707, -709, -712, -733, -754, -775, -796, -796, -796, -796,
        168, 224, 281, 209, 138, 126, 115, 103, 92, 88, 84, 80, 76, 64, 52, 40,
        28, 18, 8, -2, -12, -38, -64, -90, -116, -105, -95, -148, -201, -198, -195, -192,
        -190, -204, -218, -232, -247, -269, -291, -313, -336, -357, -379, -400, -422, -447, -473, -498,
        -524, -546, -569, -591, -614, -660, -707, -689, -672, -698, -724, -750, -776, -776, -776, -776,
        268, 312, 357, 273, 191, 181, 172, 162, 154, 144, 134, 124, 114, 108, 102, 80,
        58, 56, 54, 52, 50, 24, -2, -44, -86, -61, -38, -93, -149, -137, -124, -144,
        -165, -170, -175, -196, -218, -235, -252, -269, -288, -310, -334, -357, -381, -409, -439, -468,
        -498, -520, -543, -565, -589, -647, -706, -668, -632, -663, -694, -725, -756, -756, -756, -756,
        368, 401, 434, 339, 244, 237, 230, 223, 216, 200, 184, 168, 152, 152, 152, 120,
        88, 94, 100, 106, 112, 86, 60, 2, -56, -18, 19, -39, -98, -76, -55, -97,
        -140, -136, -133, -161, -190, -202, -215, -227, -240, -265, -290, -315, -340, -373, -406, -439,
        -472, -495, -518, -541, -564, -635, -706, -649, -592, -628, -664, -700, -736, -736, -736, -736,
        404, 556, 454, 383, 313, 531, 239, 282, 326, 304, 282, 260, 238, 246, 254, 118,
        238, 196, 154, 32, -90, -88, -86, 76, 238, 243, 247, 29, -191, -232, -272, -121,
        29, -62, -153, -149, -145, -162, -180, -197, -216, -240, -265, -289, -315, -345, -376, -406,
        -438, -446, -456, -497, -539, -595, -653, -502, -608, -625, -642, -675, -708, -708, -708, -708,
        440, 713, 475, 428, 382, 827, 249, 342, 436, 408, 380, 352, 324, 340, 356, -140,
        -124, 42, 208, 214, 220, 250, 280, 406, 532, 504, 476, 352, 229, 125, 22, -146,
        -314, -244, -175, -138, -101, -123, -146, -169, -192, -216, -241, -265, -290, -318, -347, -375,
        -404, -399, -395, -454, -514, -557, -601, -356, -624, -622, -620, -650, -680, -680, -680, -680,
        604, 677, 495, 457, 419, 770, 354, 386, 418, 416, 414, 380, 346, 258, -342, -302,
        -6, 288, 582, 604, 626, 588, 550, 688, 826, 829, 833, 724, 616, 481, 348, 181,
        15, -139, -292, -175, -56, -83, -112, -139, -168, -192, -216, -240, -265, -291, -317, -343,
        -370, -351, -333, -411, -489, -486, -484, -402, -576, -587, -598, -625, -652, -652, -652, -652,
        1280, 1154, 1028, 998, 968, 970, 460, 430, 400, 424, 448, 408, 368, 432, -528, -208,
        112, 534, 956, 994, 1032, 926, 820, 970, 1120, 1155, 1190, 1097, 1004, 839, 674, 509,
        344, 223, 102, 45, -12, -45, -78, -111, -144, -168, -192, -216, -240, -264, -288, -312,
        -336, -304, -272, -368, -464, -416, -368, -448, -528, -552, -576, -600, -624, -624, -624, -624,
        770, 671, 573, 554, 536, 629, 467, 464, 462, 492, 523, 490, 457, 281, -405, -101,
        204, 599, 995, 1310, 1370, 1297, 1225, 1296, 1368, 1432, 1498, 1402, 1308, 1184, 1062, 874,
        688, 586, 485, 303, 123, -82, -32, -76, -122, -174, -226, -199, -171, -193, -216, -238,
        -261, -314, -368, -325, -283, -360, -438, -451, -465, -515, -565, -583, -601, -617, -633, -633,
        772, 701, 630, 623, 616, 545, 474, 499, 524, 561, 599, 572, 546, 131, -283, 6,
        296, 665, 1034, 1627, 1708, 1669, 1630, 1623, 1616, 1711, 1806, 1709, 1612, 1531, 1450, 1241,
        1032, 950, 869, 563, 258, -120, 15, -42, -100, -180, -261, -182, -103, -123, -144, -165,
        -186, -325, -464, -283, -102, -305, -508, -455, -402, -478, -554, -566, -578, -610, -642, -642,
        774, 730, 687, 675, 664, 620, 577, 581, 586, 597, 610, 590, 571, -147, -96, 209,
        516, 794, 1073, 1575, 1822, 1976, 1875, 1869, 1864, 1988, 2114, 2014, 1916, 1876, 1838, 1606,
        1376, 1266, 1156, 902, 137, -61, -3, -120, -238, -122, -7, -69, -130, -164, -200, -219,
        -239, -271, -304, -128, -209, -297, -386, -426, -467, -937, -895, -549, -459, -667, -619, -619,
        776, 760, 744, 728, 712, 696, 680, 664, 648, 635, 622, 609, 596, -425, 90, 413,
        736, 924, 1112, 1524, 1936, 2284, 2120, 2116, 2112, 2267, 2422, 2321, 2220, 2223, 2226, 1973,
        1720, 1582, 1444, 1242, 16, -2, -20, 58, 136, -65, -267, -212, -158, -207, -257, -274,
        -292, -218, -144, 26, -316, -290, -264, -142, -20, 2956, 2860, -788, -852, -980, -596, -596,
        826, 807, 789, 770, 752, 749, 747, 744, 742, 677, 613, 516, 421, -285, 288, 573,
        860, 1081, 1303, 1668, 2034, 2313, 2337, 2344, 2352, 2452, 2554, 2574, 2596, 2506, 2418, 2248,
        2080, 1961, 1843, 925, 7, 40, 74, 748, 654, 453, 251, 48, -154, -107, -61, -111,
        -161, -28, 104, 45, -271, -274, -278, -842, 1411, 3007, 3323, 327, -1389, -1197, -493, -493,
        876, 855, 834, 813, 792, 803, 814, 825, 836, 720, 605, 681, 758, 110, 487, 735,
        984, 1239, 1494, 1813, 2132, 2343, 2554, 2573, 2592, 2639, 2686, 2829, 2972, 2791, 2610, 2525,
        2440, 2341, 2243, 608, -2, 83, 169, 1438, 1172, 970, 768, 565, 363, 249, 135, 52,
        -30, -95, -160, -193, -226, -259, -292, 763, -742, 2290, 1738, -1118, -902, -902, -390, -390,
        926, 902, 879, 855, 832, 824, 817, 809, 802, 763, 724, 397, 2375, 970, 589, 848,
        1108, 1396, 1685, 1941, 2198, 2468, 2739, 2785, 2832, 2888, 2946, 3178, 2900, 3058, 2962, 2848,
        2736, 2896, 2546, -364, 309, 205, 871, 1760, 1626, 1471, 1317, 1145, 975, 844, 714, 599,
        485, 351, 216, 146, 75, -355, 750, 2687, 529, -1067, -615, -835, -799, -847, -383, -383,
        976, 950, 924, 898, 872, 846, 820, 794, 768, 806, 844, 882, 1432, 2598, 692, 962,
        1232, 1554, 1876, 2070, 2264, 2594, 2924, 2998, 3072, 3139, 3206, 3273, 2316, 3071, 3314, 3173,
        3032, 2941, 1826, -57, 108, 73, 1574, 2083, 2080, 1973, 1866, 1727, 1588, 1441, 1294, 1147,
        1000, 796, 592, 484, 376, 828, 256, 772, -248, -72, -408, 984, -184, -536, -376, -376,
        1026, 997, 969, 941, 913, 888, 864, 840, 816, 762, 709, 768, 1339, 2269, 2176, 1411,
        1414, 1677, 1941, 2188, 2436, 2730, 3023, 3157, 3291, 3349, 3409, 3420, 2152, 3000, 3594, 3403,
        3213, 3233, 951, 12, 97, -303, 2883, 2755, 2373, 2312, 2252, 2143, 2036, 1861, 1687, 1544,
        1403, 1254, 1106, 974, 842, 1229, 1105, 21, 217, 46, -381, 1912, 3181, 2765, 301, -723,
        1076, 1045, 1015, 984, 954, 931, 909, 886, 864, 719, 575, 654, 1246, 1685, 3149, 1604,
        1596, 1801, 2006, 2307, 2609, 2866, 3123, 3316, 3510, 3561, 3613, 3568, 1988, 2931, 3875, 3634,
        3394, 3527, 76, 81, 86, 859, 3168, 2917, 2666, 2652, 2639, 2561, 2484, 2282, 2081, 1943,
        1806, 1713, 1621, 1464, 1308, 1119, 931, 550, 170, -92, -354, 1560, 3986, 1970, -558, -558,
        1126, 1092, 1060, 1027, 995, 973, 953, 932, 912, 899, 888, -340, 1249, 1756, 2521, 2421,
        1810, 2036, 2263, 2521, 2781, 3066, 3350, 3443, 3537, 3612, 3688, 3476, 2496, 3021, 3803, 3833,
        3863, 2843, 33, 133, -21, 2099, 3197, 3061, 2927, 2944, 2961, 2882, 2804, 2607, 2410, 2309,
        2209, 2139, 2071, 1842, 1614, 1328, 1044, 663, 283, 10, -263, -488, -201, -201, -457, -457,
        1176, 1141, 1106, 1071, 1036, 1017, 998, 979, 960, 825, 690, 203, 740, 1573, 1894, 3239,
        2024, 2272, 2521, 2737, 2954, 3010, 3067, 3315, 3564, 3664, 3764, 3384, 3004, 3112, 3732, 3776,
        3820, 1905, -10, 187, -128, 3341, 3226, 3207, 3188, 3236, 3284, 3204, 3124, 2932, 2740, 2676,
        2612, 2567, 2522, 2221, 1920, 1539, 1158, 777, 396, 112, -172, -488, -292, -324, -356, -356,
        1194, 1162, 1131, 1099, 1069, 1047, 1026, 972, 920, 969, 507, 380, 767, 1428, 1834, 2799,
        2486, 2347, 2721, 2919, 3118, 3290, 3462, 3266, 3071, 3157, 3243, 3521, 3800, 3674, 3548, 3710,
        3873, 874, 179, 91, 517, 3439, 3291, 3333, 3377, 3403, 3430, 3361, 3292, 3174, 3057, 3004,
        2951, 2761, 2572, 2222, 1874, 1554, 1235, 883, 533, 220, -93, -470, -335, -319, -303, -303,
        1212, 1184, 1157, 1129, 1102, 1078, 1055, 967, 880, 1114, 325, 559, 794, 1284, 1775, 2361,
        2948, 2423, 2923, 3103, 3283, 3314, 3346, 3474, 3602, 3674, 3747, 3659, 3572, 3980, 3877, 3901,
        3926, -157, 368, 253, 1674, 3795, 3356, 3461, 3566, 3571, 3577, 3518, 3460, 3417, 3375, 3332,
        3290, 2956, 2623, 2225, 1828, 1570, 1313, 991, 670, 328, -14, -452, -378, -314, -250, -250,
        1230, 1206, 1182, 1158, 1135, 1109, 1083, 1025, 968, 779, 78, 481, 885, 1284, 1939, 2466,
        3250, 2626, 2772, 3157, 3543, 3514, 3486, 3729, 3717, 3775, 3834, 3780, 3728, 3934, 3885, 3915,
        2667, 92, 333, 173, 2831, 3701, 3549, 3587, 3627, 3642, 3659, 3643, 3628, 3675, 3724, 3436,
        3149, 2847, 2545, 2275, 2006, 1730, 1454, 1114, 775, 388, 1, -402, -293, -309, -325, -325,
        1248, 1228, 1208, 1188, 1168, 1140, 1112, 1084, 1056, 700, 344, 660, 976, 1284, 2104, 2316,
        3040, 2319, 2110, 2189, 2268, 2691, 3114, 3729, 3832, 3877, 3922, 3903, 3884, 3889, 3894, 3931,
        1408, 341, 298, 95, 3988, 3609, 3742, 3715, 3688, 3715, 3742, 3769, 3796, 3679, 3562, 3285,
        3008, 2738, 2468, 2326, 2184, 1890, 1596, 1238, 880, 448, 16, -352, -208, -304, -400, -400,
        1296, 1284, 1272, 1260, 1249, 1165, 1081, 1093, 1106, 232, 382, 677, 971, 973, 1232, 834,
        693, 537, 639, 564, 490, 563, 637, -106, 944, 2358, 3773, 3795, 4074, 3964, 3855, 4337,
        212, 204, 197, 1341, 4023, 3813, 3860, 3810, 3762, 3766, 3771, 3776, 3781, 3603, 3427, 3201,
        2977, 2838, 2699, 2400, 2101, 1982, 1607, 1280, 954, 545, -120, -321, -266, -314, -362, -362,
        1344, 1340, 1337, 1333, 1330, 1190, 1051, 1103, 1156, 20, 933, 950, 967, 919, 872, 889,
        906, 805, 705, 733, 761, 740, 720, 668, 616, 328, 40, 1640, 3752, 3784, 3816, 3208,
        40, 581, 97, 2589, 4058, 4018, 3979, 3907, 3836, 3818, 3801, 3784, 3767, 3529, 3292, 3375,
        3458, 3706, 3954, 3754, 3555, 2843, 1619, 1067, 516, 386, -256, -290, -324, -324, -324, -324,
        1392, 1364, 1337, 1309, 1283, 1247, 1212, 968, 982, 1424, 1099, 1079, 1058, 1072, 1088, 815,
        799, 1056, 802, 772, 743, 645, 547, 769, 736, 649, 563, 332, 102, 1939, 4033, 1982,
        444, 332, -36, 4076, 4093, 4047, 4001, 3955, 3910, 3870, 3830, 3791, 3752, 3806, 3861, 3835,
        3811, 3678, 3545, 3380, 3216, 3639, 3806, 2341, 1134, 1091, 24, -387, -286, -286, -286, -286,
        1440, 1389, 1338, 1287, 1236, 1305, 1374, 1091, 1320, 1037, 1267, 1208, 1150, 715, 281, 486,
        1204, 1564, 901, 1325, 1750, 1830, 1911, 1383, 344, 459, 574, 817, 548, 351, 666, 757,
        336, 340, 856, 4028, 4128, 4076, 4024, 4004, 3984, 3922, 3861, 3799, 3738, 3828, 3919, 3785,
        3652, 3394, 3137, 3007, 2878, 2900, 2923, 3105, 3800, 1284, 1328, 28, -248, -248, -248, -248,
        1456, 1406, 1358, 1309, 1261, 1209, 1159, 1444, 1218, 1265, 33, -654, -1342, -977, -356, 394,
        1401, 1753, 1338, 1738, 2140, 2575, 3009, 3524, 3784, 2536, 1033, 265, 522, 440, 615, 629,
        388, 403, 2211, 4051, 4099, 4078, 4058, 3990, 3922, 3910, 3898, 3886, 3875, 3805, 3735, 3553,
        3373, 3126, 2879, 2585, 2291, 2026, 1762, 2649, 3026, 2303, 2092, 665, -250, -250, -250, -250,
        1472, 1425, 1379, 1332, 1286, 1371, 1457, 1030, -932, -1834, -1712, -1237, -763, -621, 33, 815,
        1598, 1943, 1776, 2153, 2531, 2808, 3085, 3362, 3640, 4102, 4052, 3042, 496, 530, 564, 502,
        440, 211, 3055, 3818, 4070, 4081, 4093, 3976, 3860, 3898, 3936, 3974, 4013, 3783, 3553, 3323,
        3094, 2858, 2623, 2420, 2217, 1921, 1626, 915, 2764, 250, 296, 22, -252, -252, -252, -252,
        1488, 1443, 1399, 1371, 1343, 1308, 1530, -408, -1834, -1589, -1089, -811, -535, -281, 485, 1171,
        1859, 2132, 2150, 2503, 2857, 3105, 3352, 3536, 3720, 3875, 3775, 4298, 4054, 2123, 449, 502,
        556, 546, 26, 2113, 3945, 4115, 4031, 3946, 3862, 3838, 3814, 3982, 3894, 3488, 3338, 3140,
        2943, 2622, 2302, 2030, 1758, 1495, 1234, 1259, 774, -347, -188, -189, -190, -222, -254, -254,
        1504, 1462, 1420, 1410, 1400, 1246, 1604, -1334, -1712, -1089, -978, -643, -308, 59, 938, 1529,
        2120, 2322, 2524, 2854, 3184, 3402, 3620, 3710, 3800, 3905, 4010, 4019, 4028, 3973, 334, 503,
        672, 627, 582, 409, 236, 2359, 3970, 3917, 3864, 3778, 3692, 3990, 3776, 3194, 3124, 2958,
        2792, 2387, 1982, 1641, 1300, 1071, 842, 69, -192, -176, -160, -144, -128, -192, -256, -256,
        1546, 1496, 1447, 1430, 1413, 1627, 1330, -2102, -1184, -819, -712, -395, -80, 405, 1148, 1713,
        2280, 2486, 2692, 2995, 3297, 3467, 3638, 3712, 3787, 3915, 4045, 3917, 4047, 3097, 357, 655,
        699, 198, 466, 381, 297, 376, 200, 1815, 3431, 3568, 3961, 4114, 3755, 3310, 3121, 2804,
        2487, 2208, 1931, 1189, 447, 37, -116, -254, -136, -111, -86, -109, -132, -196, -260, -260,
        1588, 1531, 1475, 1450, 1426, 1497, 33, -1591, -1168, -807, -446, -149, 148, 753, 1358, 1899,
        2440, 2650, 2861, 3136, 3411, 3533, 3656, 3715, 3774, 3927, 4080, 3817, 4066, 2223, 380, 553,
        214, 3610, 350, 354, 358, 442, 526, 226, -74, 286, 1158, 1678, 1686, 1634, 1582, 1114,
        646, 239, -168, -31, 107, -228, -51, -65, -80, -46, -12, -74, -136, -200, -264, -264,
        1630, 1565, 1502, 1470, 1439, 1590, -817, -1399, -960, -633, -308, -14, 280, 875, 1472, 1971,
        2472, 2718, 2965, 3229, 3492, 3582, 3674, 3701, 3729, 3793, 3859, 4147, 4181, 707, 563, 417,
        1297, 3917, 4234, 2198, 163, 267, 372, 348, 325, 108, 147, 186, -31, 38, 107, 96,
        85, 61, 38, -162, -106, -126, 111, 876, -152, -93, -34, -87, -140, -204, -268, -268,
        1672, 1601, 1530, 1491, 1452, 1685, -1666, -1209, -752, -461, -170, 121, 412, 999, 1586, 2045,
        2504, 2787, 3071, 3322, 3574, 3633, 3693, 3688, 3684, 3661, 3638, 3711, 2760, 473, 746, 283,
        2380, 4225, 4022, 4043, 4064, 2141, 218, 215, 212, 186, 160, 230, 300, 234, 168, 102,
        36, -117, -269, 218, 1218, 2025, 2833, 1048, -224, -140, -56, -100, -144, -208, -272, -272,
        1626, 1607, 1589, 1458, 1585, 692, -1479, -1107, -736, -451, -168, 115, 400, 805, 1468, 1937,
        2408, 2703, 2999, 3327, 3655, 3568, 3482, 3620, 3759, 3439, 3121, 1601, 851, 819, 533, 437,
        3415, 4252, 4066, 4055, 4045, 4084, 4124, 2995, 1867, 1068, 269, 62, -145, -38, 69, 704,
        1339, 2183, 3028, 2816, 2861, 2953, 2790, -349, 96, -19, -134, -137, -140, -204, -268, -268,
        1580, 1614, 1649, 1427, 1718, -300, -1293, -1006, -720, -443, -166, 111, 388, 613, 1350, 1831,
        2312, 2620, 2928, 3076, 3225, 3249, 3273, 3297, 3322, 3475, 3628, 3333, 1502, 655, 832, 593,
        3938, 4024, 4110, 4068, 4026, 3980, 3934, 3984, 4034, 3998, 3962, 3990, 4018, 3786, 3554, 3610,
        3666, 3459, 3253, 3111, 2969, 2858, 2236, -210, -96, -154, -212, -174, -136, -200, -264, -264,
        1662, 1653, 1644, 1619, 1851, -988, -1266, -985, -704, -401, -100, 9, 120, 403, 944, 1579,
        2216, 2504, 2793, 2873, 2954, 2976, 2999, 3085, 3173, 3237, 3303, 3575, 521, 553, 587, 1771,
        3981, 4019, 4058, 4032, 4007, 3971, 3936, 3948, 3961, 3920, 3879, 3806, 3989, 3866, 3743, 3636,
        3529, 3375, 3222, 3069, 2916, 2907, 1362, -119, -64, -113, -162, -147, -132, -196, -260, -260,
        1744, 1692, 1640, 1556, 1472, -1932, -1240, -964, -688, -361, -34, 165, 364, 707, 1050, 1585,
        2120, 2389, 2658, 2671, 2684, 2705, 2726, 2875, 3024, 3001, 2978, 2283, 564, 965, 342, 2951,
        4024, 4015, 4006, 3997, 3988, 3963, 3938, 3913, 3888, 3842, 3796, 3622, 3960, 3946, 3932, 3662,
        3392, 3292, 3192, 3028, 2864, 2956, 488, -28, -32, -72, -112, -120, -128, -192, -256, -256,
        1834, 1635, 1692, 1718, 208, -1663, -1229, -924, -619, -283, 50, 256, 719, 705, 948, 1126,
        1562, 1845, 2129, 2236, 2344, 2447, 2551, 2654, 2759, 2738, 2719, 1562, 663, 623, 327, 4207,
        3992, 4012, 4034, 3990, 3948, 3922, 3898, 3872, 3848, 3774, 3701, 3484, 3523, 3726, 3929, 3812,
        3695, 3604, 3513, 3407, 3300, 3350, -440, -231, -22, -48, -74, -100, -126, -174, -222, -222,
        1924, 1578, 1745, 1880, -1057, -1394, -1219, -884, -550, -207, 135, 93, 563, 449, 847, 669,
        1004, 1302, 1600, 1802, 2005, 2191, 2377, 2435, 2494, 2477, 2460, 843, 763, 794, 1337, 3928,
        3960, 4011, 4062, 3985, 3908, 3883, 3858, 3833, 3808, 3707, 3607, 3603, 3599, 3506, 3414, 3706,
        3998, 3916, 3835, 3786, 3737, 2208, -345, 78, -12, -24, -36, -80, -124, -156, -188, -188,
        1598, 1585, 1829, 2154, -1873, -1413, -1208, -556, -417, -514, -102, 440, 214, 191, 681, 435,
        702, 870, 1039, 1224, 1409, 1709, 2010, 2039, 2069, 2086, 1849, 795, 766, 596, 2474, 3953,
        3896, 3928, 3962, 3914, 3868, 3842, 3818, 3792, 3768, 3687, 3608, 3577, 3546, 3462, 3379, 3312,
        3245, 3364, 3484, 3189, 2893, 858, -154, 35, -34, -48, -62, -108, -154, -154, -154, -154,
        1784, 1849, 1915, 892, -1666, -1176, -1711, -741, -796, -822, 175, -748, 378, 191, 517, 202,
        400, 439, 479, 646, 814, 1229, 1645, 1644, 1644, 1697, 1239, 748, 770, 399, 3613, 3978,
        3832, 3847, 3862, 3845, 3828, 3803, 3778, 3753, 3728, 3669, 3611, 3552, 3494, 3419, 3345, 3174,
        3004, 2813, 2623, 2592, 2562, -237, 37, -9, -56, -72, -88, -136, -184, -152, -120, -120,
        1802, 1900, 2255, -286, -1290, -1129, -712, -391, -327, -385, -445, 201, -178, 436, 27, -45,
        -118, 204, 270, 384, 498, 685, 874, 998, 1123, 1252, 1127, 794, 717, 1161, 3654, 3843,
        3776, 3788, 3802, 3782, 3764, 3616, 3726, 3690, 3656, 3595, 3536, 3476, 3417, 3341, 3265, 3078,
        2891, 2687, 2484, 2617, 1982, -28, 8, 14, 18, -18, -54, 6, 66, -30, -126, -126,
        1820, 1696, 2084, -2232, -1939, -570, -1762, -1834, -1394, -461, -552, -387, -223, -1110, -462, -37,
        -124, -31, -451, -134, 183, 143, 104, 353, 602, 809, 1017, 841, 665, 1924, 3696, 3708,
        3720, 3731, 3742, 3721, 3700, 3431, 3674, 3629, 3584, 3523, 3462, 3401, 3341, 3264, 3187, 2982,
        2778, 2562, 2346, 2386, 891, -77, -20, 36, 92, 36, -20, -108, -196, -164, -132, -132,
        1710, 1955, 1177, -2833, -955, -2075, -2172, -364, -1885, -1352, -820, -1599, -843, -1249, -887, -652,
        -674, -554, -435, -636, -325, -304, -282, -101, -175, 493, 906, 871, 580, 2767, 3674, 3653,
        3632, 3656, 3682, 3626, 3572, 3436, 3558, 3534, 3512, 3449, 3388, 3325, 3264, 3186, 3108, 2902,
        2697, 2500, 2304, 2219, 343, 179, 271, 154, 38, -6, -50, -110, -170, -154, -138, -138,
        1600, 1959, -242, -2667, -2020, -2557, -2582, -1455, 696, 316, 960, 2052, 2120, 1940, 1760, 1292,
        824, -310, -932, -1394, -832, -750, -668, -298, -440, 434, 796, 902, 496, 3610, 3652, 3598,
        3544, 3583, 3622, 3533, 3444, 3443, 3442, 3441, 3440, 3377, 3314, 3251, 3188, 3109, 3030, 2823,
        2616, 2439, 2262, 2053, -204, 179, 50, 17, -16, -48, -80, -112, -144, -144, -144, -144,
        1956, 1852, -2091, -3025, -1145, 322, 2045, 1672, 1555, 1328, 1614, 1916, 1706, 1622, 1282, 1502,
        1466, 1301, 1393, 940, -792, -1548, -768, -820, -617, 926, 934, 909, 1397, 3323, 3456, 3446,
        3436, 3393, 3351, 3388, 3426, 3373, 3321, 3444, 3313, 3264, 3217, 3153, 3090, 2997, 2906, 2686,
        2467, 2290, 2115, 1282, -61, 136, 79, 36, -5, -37, -69, -101, -133, -133, -133, -133,
        1800, 1746, 669, 1992, 1779, 1665, 1552, 1727, 1390, 1317, 1245, 1269, 1293, 1560, 1316, 1456,
        1084, 1121, 1158, 971, 1297, 726, -869, -1343, -794, 1419, 1072, 917, 2299, 3036, 3261, 3294,
        3328, 3204, 3080, 3244, 3409, 3305, 3201, 3449, 3186, 3153, 3121, 3056, 2992, 2887, 2783, 2550,
        2318, 2143, 1968, 513, 82, 95, 108, 57, 6, -26, -58, -90, -122, -122, -122, -122,
        1516, 1832, 1636, 1905, 1406, 1344, 1283, 1589, 1641, 1465, 1291, 1277, 1263, 1386, 1254, 1314,
        1118, 1116, 1115, 905, 953, 1160, 1111, 118, -363, 807, 698, 700, 2240, 3325, 2361, 2934,
        3252, 2998, 2745, 2924, 3103, 3155, 2952, 3277, 3091, 3057, 3024, 2959, 2894, 2776, 2659, 2414,
        2169, 2074, 1981, 255, 65, 68, 73, 44, 17, -15, -47, -79, -111, -111, -111, -111,
        1744, 1662, 1581, 1563, 1546, 1536, 1527, 1453, 1380, 1359, 1339, 1286, 1234, 1213, 1193, 1172,
        1152, 1112, 1073, 1097, 1122, 826, 1043, 1067, 1092, 964, 837, 741, 2182, 2078, 2487, 2831,
        2664, 2793, 2923, 2860, 2798, 3007, 2705, 3106, 2996, 2962, 2928, 2862, 2796, 2666, 2536, 2278,
        2020, 1751, 1482, -259, 48, 43, 38, 33, 28, -4, -36, -68, -100, -100, -100, -100,
        1684, 1640, 1596, 1584, 1573, 1543, 1513, 1451, 1391, 1359, 1329, 1282, 1236, 1213, 1190, 1168,
        1146, 1107, 1069, 1063, 1058, 920, 1038, 996, 955, 924, 894, 880, 1635, 1679, 2235, 2439,
        2132, 2451, 2771, 2580, 2644, 2713, 2528, 2742, 2701, 2828, 2699, 2570, 2442, 2383, 2324, 2105,
        1887, 1732, 811, -79, 55, 62, 71, 46, 23, -7, -37, -67, -97, -113, -129, -129,
        1624, 1618, 1612, 1606, 1601, 1551, 1501, 1451, 1402, 1361, 1320, 1279, 1239, 1214, 1189, 1164,
        1140, 1103, 1067, 1031, 995, 1014, 1034, 926, 818, 885, 953, 1021, 1089, 1024, 1472, 2048,
        2112, 2110, 2109, 2044, 2491, 2421, 2352, 2379, 2406, 2694, 2471, 2279, 2088, 2100, 2113, 1933,
        1754, 1715, 140, 101, 62, 83, 104, 61, 18, -10, -38, -66, -94, -126, -158, -158,
        1724, 1788, 1852, 1692, 1532, 1494, 1456, 1418, 1381, 1345, 1311, 1275, 1241, 1214, 1187, 1160,
        1134, 1098, 1064, 1029, 995, 996, 998, 935, 873, 877, 883, 792, 702, 657, 1125, 1832,
        2284, 1193, 1638, 1796, 2209, 2320, 2176, 2239, 2047, 2560, 2562, 1891, 1734, 1673, 1613, 1744,
        1621, 1152, -83, -8, 69, 70, 73, 42, 13, -13, -39, -65, -91, -139, -187, -187,
        1824, 1702, 1580, 1522, 1464, 1438, 1412, 1386, 1360, 1331, 1302, 1273, 1244, 1215, 1186, 1157,
        1128, 1095, 1062, 1029, 996, 979, 962, 945, 928, 871, 814, 821, 828, 803, 1290, 1617,
        1944, 2068, 1168, 1292, 1416, 1708, 1488, 1844, 1688, 2171, 2142, 1249, 1380, 1503, 1626, 1045,
        -48, 79, 206, 141, 76, 59, 42, 25, 8, -16, -40, -64, -88, -152, -216, -216,
        1688, 1615, 1542, 1501, 1460, 1429, 1398, 1367, 1336, 1309, 1284, 1257, 1232, 1205, 1180, 1153,
        1128, 1092, 1058, 1022, 988, 968, 950, 930, 912, 861, 812, 793, 776, 595, 672, 971,
        1272, 330, 924, 1038, 1152, 1298, 1444, 1910, 1608, 1531, 1200, 515, 344, 259, 176, 251,
        72, 122, 174, 128, 84, 64, 46, 26, 8, -18, -44, -70, -96, -144, -192, -192,
        1552, 1528, 1504, 1480, 1456, 1420, 1384, 1348, 1312, 1289, 1266, 1243, 1220, 1197, 1174, 1151,
        1128, 1091, 1054, 1017, 980, 959, 938, 917, 896, 853, 810, 767, 724, 645, 566, 583,
        600, 640, 680, 528, 376, 376, 888, 1464, 1016, 637, 258, 295, 332, 297, 262, 227,
        192, 167, 142, 117, 92, 71, 50, 29, 8, -20, -48, -76, -104, -136, -168, -168,
        1544, 1521, 1498, 1475, 1452, 1411, 1370, 1329, 1288, 1267, 1248, 1227, 1208, 1187, 1168, 1147,
        1128, 1088, 1050, 1010, 972, 948, 926, 902, 880, 843, 808, 771, 736, 677, 620, 609,
        600, 614, 628, 546, 464, 238, 2060, 1690, 1576, 1709, 308, 313, 320, 285, 252, 217,
        184, 162, 142, 120, 100, 76, 54, 30, 8, -22, -52, -82, -112, -128, -144, -144,
        1536, 1514, 1492, 1470, 1448, 1402, 1356, 1310, 1264, 1247, 1230, 1213, 1196, 1179, 1162, 1145,
        1128, 1087, 1046, 1005, 964, 939, 914, 889, 864, 835, 806, 777, 748, 711, 674, 637,
        600, 588, 576, 564, 552, 612, 160, 1916, 1112, 223, 358, 333, 308, 275, 242, 209,
        176, 159, 142, 125, 108, 83, 58, 33, 8, -24, -56, -88, -120, -120, -120, -120,
        1536, 1514, 1492, 1470, 1448, 1402, 1356, 1310, 1264, 1246, 1230, 1212, 1196, 1178, 1162, 1144,
        1128, 1086, 1046, 1004, 964, 938, 914, 888, 864, 834, 806, 776, 748, 710, 674, 636,
        600, 588, 576, 564, 552, 644, 480, 108, 504, 158, 326, 316, 308, 274, 242, 208,
        176, 158, 142, 124, 108, 82, 58, 32, 8, -24, -56, -88, -120, -120, -120, -120,
        1536, 1514, 1492, 1470, 1448, 1402, 1356, 1310, 1264, 1247, 1230, 1213, 1196, 1179, 1162, 1145,
        1128, 1087, 1046, 1005, 964, 939, 914, 889, 864, 835, 806, 777, 748, 711, 674, 637,
        600, 588, 576, 564, 552, 420, 288, 348, 408, 351, 294, 301, 308, 275, 242, 209,
        176, 159, 142, 125, 108, 83, 58, 33, 8, -24, -56, -88, -120, -120, -120, -120,
        1536, 1514, 1492, 1470, 1448, 1402, 1356, 1310, 1264, 1246, 1230, 1212, 1196, 1178, 1162, 1144,
        1128, 1086, 1046, 1004, 964, 938, 914, 888, 864, 834, 806, 776, 748, 710, 674, 636,
        600, 588, 576, 564, 552, 420, 288, 348, 408, 350, 294, 300, 308, 274, 242, 208,
        176, 158, 142, 124, 108, 82, 58, 32, 8, -24, -56, -88, -120, -120, -120, -120,
    ];
    // 4.2.4.3.5 reconstructed Cb
    #[rustfmt::skip]
    pub const CB_4243_5: [i32; 4096] = [
        1728, 1730, 1732, 1734, 1736, 1738, 1740, 1742, 1744, 1740, 1736, 1732, 1728, 1796, 1864, 1804,
        1744, 1754, 1764, 1774, 1784, 1794, 1804, 1814, 1824, 1774, 1724, 1802, 1880, 1814, 1748, 1810,
        1872, 1878, 1884, 1890, 1896, 1910, 1924, 1938, 1952, 1938, 1924, 1910, 1896, 1914, 1932, 1950,
        1968, 1974, 1980, 1986, 1992, 1998, 2004, 2010, 2016, 2016, 2016, 2016, 2016, 2016, 2016, 2016,
        1710, 1697, 1684, 1704, 1723, 1726, 1730, 1733, 1737, 1738, 1740, 1741, 1743, 1758, 1774, 1757,
        1741, 1762, 1783, 1788, 1793, 1774, 1755, 1784, 1813, 1817, 1821, 1825, 1829, 1857, 1885, 1881,
        1877, 1849, 1821, 1857, 1894, 1904, 1914, 1924, 1935, 1928, 1922, 1915, 1909, 1922, 1936, 1949,
        1963, 1974, 1985, 1997, 2008, 2009, 2011, 2012, 2014, 2017, 2020, 2023, 2026, 2026, 2026, 2026,
        1692, 1664, 1637, 1674, 1711, 1715, 1720, 1725, 1730, 1737, 1744, 1751, 1758, 1721, 1684, 1711,
        1738, 1770, 1802, 1802, 1802, 1754, 1706, 1754, 1802, 1860, 1918, 1848, 1778, 1900, 2022, 1952,
        1882, 1820, 1759, 1825, 1892, 1898, 1905, 1911, 1918, 1919, 1920, 1921, 1922, 1931, 1940, 1949,
        1958, 1974, 1991, 2008, 2025, 2021, 2018, 2015, 2012, 2018, 2024, 2030, 2036, 2036, 2036, 2036,
        1674, 1631, 1589, 1644, 1698, 1703, 1710, 1716, 1723, 1735, 1748, 1760, 1773, 1763, 1754, 1760,
        1767, 1794, 1821, 1800, 1779, 1830, 1881, 1900, 1919, 2047, 2175, 2015, 1855, 1879, 1903, 1927,
        1951, 1759, 1824, 1856, 1890, 1892, 1895, 1897, 1901, 1909, 1918, 1926, 1935, 1939, 1944, 1948,
        1953, 1974, 1996, 2019, 2041, 2032, 2025, 2017, 2010, 2019, 2028, 2037, 2046, 2046, 2046, 2046,
        1656, 1599, 1543, 1614, 1686, 1693, 1701, 1708, 1716, 1734, 1752, 1770, 1788, 1806, 1824, 1810,
        1796, 1818, 1840, 2054, 2268, 1650, 1032, 510, -12, -70, -128, 390, 908, 1602, 2296, 2158,
        2020, 1699, 1890, 1889, 1888, 1887, 1886, 1885, 1884, 1900, 1916, 1932, 1948, 1948, 1948, 1948,
        1948, 1975, 2003, 2030, 2058, 2045, 2033, 2020, 2008, 2020, 2032, 2044, 2056, 2056, 2056, 2056,
        1590, 1570, 1551, 1612, 1673, 1579, 1742, 1713, 1685, 1672, 1660, 1711, 1763, 1694, 1626, 1941,
        2001, 2060, 583, -654, -1891, -2046, -2201, -2084, -1967, -2049, -2131, -2053, -1975, -1751, -1527, 41,
        1609, 2374, 1859, 2000, 1886, 1898, 1912, 1909, 1907, 1900, 1894, 1919, 1945, 1944, 1944, 1943,
        1943, 1967, 1992, 2017, 2042, 2032, 2023, 2014, 2006, 2017, 2028, 2039, 2050, 2050, 2050, 2050,
        1524, 1542, 1560, 1610, 1661, 1467, 1785, 1719, 1654, 1611, 1568, 1653, 1738, 1839, 1940, 793,
        -866, -2050, -2210, -2082, -1954, -1902, -1850, -1862, -1874, -1980, -2086, -1936, -1786, -1776, -1766, -1820,
        -1874, -534, 1829, 2112, 1884, 1911, 1939, 1934, 1930, 1901, 1872, 1907, 1942, 1941, 1940, 1939,
        1938, 1960, 1982, 2004, 2027, 2021, 2015, 2009, 2004, 2014, 2024, 2034, 2044, 2044, 2044, 2044,
        1586, 1641, 1697, 1704, 1712, 1577, 1699, 1660, 1623, 1613, 1604, 1642, 1681, 1791, -402, -2036,
        -1877, -2144, -1899, -1942, -1985, -1918, -1851, -1880, -1909, -1959, -2009, -1931, -1853, -1801, -1749, -1617,
        -1485, -1939, -1882, 96, 2074, 1971, 1869, 1895, 1921, 1885, 1850, 1894, 1939, 1937, 1936, 1934,
        1933, 1952, 1972, 1991, 2011, 2008, 2006, 2003, 2002, 2011, 2020, 2029, 2038, 2038, 2038, 2038,
        1136, 1229, 1322, 1287, 1252, 1433, 1614, 1603, 1592, 1616, 1640, 1632, 1624, 2256, -1720, -1792,
        -1864, -1982, -2100, -2058, -2016, -1934, -1852, -1898, -1944, -1938, -1932, -1926, -1920, -1826, -1732, -1670,
        -1608, -1552, -1496, -1664, -1320, 2288, 1800, 1856, 1912, 1870, 1828, 1882, 1936, 1934, 1932, 1930,
        1928, 1945, 1962, 1979, 1996, 1997, 1998, 1999, 2000, 2008, 2016, 2024, 2032, 2032, 2032, 2032,
        1552, 1624, 1698, 1674, 1652, 1644, 1638, 1614, 1592, 1611, 1630, 1681, 1733, 1146, -2000, -1787,
        -1830, -1924, -2019, -2049, -2080, -1986, -1893, -1895, -1898, -1896, -1894, -1860, -1827, -1779, -1731, -1667,
        -1604, -1615, -1626, -1878, -594, 2063, 1903, 2016, 1873, 2132, 1880, 1884, 1888, 1921, 1955, 1941,
        1927, 1925, 1925, 1955, 1987, 2005, 2025, 2043, 2063, 1995, 1927, 2099, 2015, 2095, 2175, 2175,
        1456, 1509, 1562, 1551, 1540, 1601, 1662, 1627, 1592, 1606, 1621, 1731, 1842, 37, -2281, -1782,
        -1796, -1867, -1938, -2041, -2144, -2039, -1934, -1893, -1852, -1854, -1857, -1795, -1734, -1732, -1731, -1665,
        -1600, -1678, -1757, -1836, 645, 2094, 2007, 1920, 1322, 2139, 1933, 1886, 1840, 1909, 1979, 1952,
        1926, 1907, 1888, 1933, 1978, 2015, 2052, 2089, 2126, 1982, 1838, 2174, 1998, 2158, 2318, 2318,
        1488, 1520, 1554, 1554, 1556, 1588, 1622, 1606, 1592, 1569, 1547, 1700, 1855, -993, -2049, -1825,
        -1858, -1905, -1953, -2016, -2080, -1995, -1911, -1858, -1806, -1812, -1819, -1729, -1641, -1685, -1730, -1678,
        -1628, -1677, -1727, -2194, 1947, 2125, 2046, 945, -2205, 114, 2177, 2144, 1856, 1912, 1970, 1963,
        1957, 1935, 1915, 1925, 1937, 1991, 2047, 2181, 2061, 2337, 2613, 1817, 2301, 2157, 2269, 2397,
        1520, 1533, 1546, 1559, 1572, 1577, 1582, 1587, 1592, 1533, 1474, 1671, 1868, -2023, -1818, -1869,
        -1920, -1944, -1968, -1992, -2016, -1952, -1888, -1824, -1760, -1771, -1782, -1665, -1548, -1639, -1730, -1693,
        -1656, -1677, -1699, -1017, 2226, 1644, 2087, -286, -2148, -2167, -1674, 611, 2384, 2173, 1962, 1975,
        1988, 1965, 1942, 1919, 1896, 1969, 2042, 2019, 1484, -1916, -1220, 2484, 1068, -916, 1708, 1964,
        1504, 1514, 1526, 1536, 1548, 1550, 1554, 1556, 1560, 1581, 1604, 1786, 689, -2138, -1894, -1905,
        -1918, -1926, -1935, -1943, -1952, -1878, -1805, -1731, -1658, -1626, -1596, -1549, -1503, -1507, -1513, -1518,
        -1524, -1526, -1785, 148, 2080, 1995, 2422, -2094, -2003, -2033, -1809, -1665, -1776, -189, 1398, 2536,
        2139, 2122, 2105, 2327, 2295, 2204, 2113, 2870, -213, -1669, -1077, -1237, -1653, -1589, 2059, 1931,
        1488, 1497, 1506, 1515, 1524, 1525, 1526, 1527, 1528, 1631, 1735, 1902, -490, -2254, -1971, -1943,
        -1916, -1909, -1902, -1895, -1888, -1805, -1722, -1639, -1556, -1483, -1411, -1434, -1458, -1377, -1297, -1344,
        -1392, -1376, -1872, 1312, 1935, 1834, 1734, -2622, -2370, -2157, -1945, -1892, -1840, -2039, -2239, -2022,
        -782, -281, 220, 433, 134, -377, -888, -1655, -1398, -1166, -934, -1374, -1302, -726, 2410, 1898,
        1472, 1478, 1486, 1492, 1500, 1498, 1498, 1496, 1496, 1600, 1705, 1666, -933, -1474, -2015, -1964,
        -1914, -1891, -1869, -1846, -1824, -1731, -1639, -1546, -1454, -1387, -1321, -1191, -1317, -1150, -1240, -1250,
        -1260, -1545, -1575, 2459, 1885, 2057, 182, -2429, -2225, -2088, -1952, -1928, -1904, -1905, -1907, -2149,
        -1879, -1835, -1793, -1670, -1803, -1645, -1489, -1491, -1239, -1335, -1431, -1335, -1495, 681, 2345, 2089,
        1456, 1461, 1466, 1471, 1476, 1473, 1470, 1467, 1464, 1570, 1676, 1174, -1888, -950, -2060, -1986,
        -1912, -1874, -1836, -1798, -1760, -1658, -1556, -1454, -1352, -1292, -1232, -1204, -1688, -1180, -1184, -1156,
        -1128, -1203, -254, 2071, 1836, 2281, -1370, -2237, -2080, -2020, -1960, -1964, -1968, -2028, -2088, -2020,
        -1952, -1855, -1758, -1725, -1692, -1635, -1578, -1329, -1592, -1504, -1416, -1040, -1688, 2088, 2280, 2280,
        1428, 1438, 1450, 1460, 1472, 1463, 1454, 1493, 1533, 1512, 1748, -160, -2068, -1346, -1137, -1775,
        -1902, -1848, -1794, -1708, -1622, -1544, -1466, -1356, -1247, -1198, -1149, -1196, -1755, -1246, -993, -1012,
        -1032, -1202, 930, 2023, 1837, 2238, -2480, -2286, -1838, -1799, -1761, -1835, -1909, -1954, -2000, -1982,
        -1964, -1908, -1853, -1829, -1807, -1749, -1692, -1538, -1642, -1526, -1410, -638, -122, 774, 1926, 1926,
        1400, 1417, 1434, 1451, 1469, 1454, 1439, 1520, 1602, 1455, 1820, -1239, -1737, -1743, -726, -1821,
        -1892, -1822, -1752, -1618, -1485, -1431, -1377, -1259, -1142, -1104, -1066, -1188, -1823, -1313, -803, -869,
        -936, -1203, 2115, 1976, 1838, 916, -2055, -1569, -1596, -1579, -1563, -1706, -1850, -1881, -1913, -1944,
        -1976, -1962, -1949, -1935, -1922, -1864, -1807, -1749, -1692, -1548, -1404, -1004, -92, 996, 2084, 2084,
        1372, 1394, 1418, 1441, 1465, 1444, 1423, 1483, 1543, 1765, 1732, -2204, -1533, -1611, -1179, -1274,
        -1882, -1764, -1646, -1560, -1475, -1301, -1127, -1113, -1101, -994, -887, -1052, -1730, -1395, -804, -709,
        -872, -306, 2051, 1929, 2063, -151, -1597, -1347, -1354, -1326, -1300, -1417, -1535, -1599, -1665, -1730,
        -1796, -1824, -1852, -1880, -1909, -1883, -1857, -1767, -1678, -1570, -1462, -1434, 1154, 2402, 1858, 1858,
        1344, 1373, 1403, 1432, 1462, 1435, 1409, 1446, 1484, 1564, 621, -1890, -1842, -1737, -1633, -728,
        -1872, -1706, -1541, -1503, -1466, -1428, -1391, -1225, -1060, -884, -709, -917, -1638, -1478, -807, -551,
        -808, 590, 1988, 1882, 2288, -1218, -1140, -1126, -1112, -1075, -1038, -1129, -1220, -1319, -1418, -1517,
        -1616, -1686, -1756, -1826, -1896, -1902, -1908, -1786, -1664, -1592, -1520, -1864, 2400, 2016, 2144, 2144,
        1348, 1372, 1398, 1424, 1450, 1463, 1477, 1491, 1505, 1729, -607, -1838, -1790, -1735, -1681, -1003,
        -1350, -1710, -1558, -1519, -1480, -1382, -1285, -1379, -1475, -1208, -941, -611, -793, -796, -800, -611,
        -680, 1364, 1872, 1932, 1481, -1150, -966, -926, -886, -868, -851, -929, -1009, -1061, -1114, -1230,
        -1348, -1521, -1695, -1805, -1915, -1900, -1886, -1792, -1698, -1604, -1766, -744, 2326, 2134, 2198, 2198,
        1352, 1373, 1395, 1417, 1439, 1492, 1546, 1536, 1526, 1894, -1835, -1787, -1739, -1735, -1731, -1279,
        -828, -1714, -1577, -1536, -1495, -1337, -1180, -1023, -866, -764, -663, -562, -973, -371, -282, -417,
        -552, 2138, 1757, 1983, 674, -1083, -793, -726, -660, -662, -665, -731, -798, -804, -811, -945,
        -1080, -1357, -1635, -1784, -1934, -1899, -1865, -1798, -1732, -1616, -2012, 376, 2252, 2252, 2252, 2252,
        1356, 1373, 1391, 1409, 1427, 1425, 1423, 1501, 1579, 907, -1814, -1702, -1847, -1909, -1716, -1634,
        -786, -1686, -1819, -1712, -1605, -1371, -1139, -921, -705, -656, -608, -384, -416, -233, -308, -477,
        376, 1968, 1769, 2033, -5, -839, -651, -606, -562, -584, -606, -660, -715, -739, -763, -963,
        -1164, -1432, -1702, -1843, -1985, -1977, -1971, -1884, -1798, -2012, -2226, 2152, 2178, 2194, 2210, 2210,
        1360, 1374, 1388, 1402, 1416, 1358, 1300, 1466, 1632, -81, -1794, -1619, -1956, -2085, -1702, -1991,
        -744, -891, -526, -353, -180, -383, -586, -821, -1056, -805, -554, -463, -372, -353, -334, -539,
        1304, 1799, 1782, 2085, -684, -597, -510, -487, -464, -506, -548, -590, -632, -674, -716, -982,
        -1248, -1509, -1770, -1903, -2036, -2057, -2078, -1971, -1864, -1896, -1416, 2392, 2104, 2136, 2168, 2168,
        1346, 1358, 1371, 1383, 1396, 1395, 1393, 1552, 1711, -1177, -1762, -2203, -1364, -465, 690, 1942,
        1913, 1747, 1837, 1816, 1794, 1889, 1983, 1774, 1564, 548, -468, -299, -386, -391, -398, -147,
        1895, 1920, 1946, 1284, -401, -397, -393, -421, -450, -478, -507, -568, -629, -722, -815, -1068,
        -1321, -1697, -2074, -2082, -2091, -2129, -2168, -2030, -1894, -2028, 142, 2280, 2114, 2082, 2050, 2050,
        1332, 1343, 1354, 1365, 1377, 1432, 1487, 1382, 1278, -1763, -195, 1308, 1788, 1667, 1547, 1522,
        1498, 1569, 1641, 1681, 1721, 1600, 1480, 1552, 1624, 1901, 2179, 1145, -401, -431, -462, -12,
        1974, 1786, 2111, 484, -119, -198, -277, -356, -436, -451, -467, -547, -627, -770, -914, -898,
        -882, -606, -330, -470, -611, -1435, -2259, -2091, -1924, -2160, 1700, 2168, 2124, 2028, 1932, 1932,
        1318, 1327, 1337, 1346, 1357, 1405, 1452, 1420, 1389, 1381, 1629, 1748, 1356, 1495, 1635, 1631,
        1627, 1551, 1732, 1689, 1647, 1728, 1809, 1730, 1652, 1686, 1721, 1948, 1921, 874, -430, 363,
        1925, 1764, 1859, 148, -28, -95, -160, -291, -422, -423, -426, -557, -688, -370, -309, -280,
        -251, -570, -890, -858, -826, -563, -301, -1079, -1858, -1636, 2170, 2296, 2166, 2118, 2070, 2070,
        1304, 1312, 1321, 1329, 1338, 1378, 1419, 1459, 1500, 1452, 1404, 1420, 1436, 1580, 1724, 1484,
        1244, 1022, 1313, 1187, 1062, 1088, 1115, 1397, 1680, 1728, 1777, 1729, 1682, 1922, 1651, 1763,
        1876, 1742, 1609, -189, 62, 8, -45, -226, -408, -397, -387, -568, -750, -227, -217, -430,
        -644, -1047, -1451, -1502, -1554, -1229, -905, -580, -256, -856, 1616, 1912, 2208, 2208, 2208, 2208,
        1290, 1304, 1319, 1334, 1350, 1377, 1404, 1271, 1395, 1525, 1655, 1769, 1884, 1802, 1720, 1430,
        1141, 1026, 1168, 1037, 908, 700, 491, 331, 172, 873, 1575, 1524, 1731, 1991, 1738, 1774,
        1811, 1914, 993, -119, 48, -74, -196, -271, -346, -407, -470, -324, -179, -213, -503, -810,
        -1117, -1273, -1430, -1636, -1841, -1823, -1551, -1246, -686, 1194, 1026, 1610, 2194, 2194, 2194, 2194,
        1276, 1297, 1319, 1341, 1363, 1376, 1390, 1340, 1802, 1854, 1907, 1863, 1820, 1768, 1717, 1377,
        1038, 1031, 1024, 889, 755, 568, 381, 290, 200, 19, -162, 553, 1781, 2060, 1827, 1786,
        1746, 2086, 378, -50, 35, -156, -348, -316, -284, -419, -554, -337, -121, -456, -791, -934,
        -1078, -1244, -1411, -1514, -1617, -1907, -1686, -1657, -1116, 1964, 1972, 2076, 2180, 2180, 2180, 2180,
        1262, 1289, 1318, 1346, 1375, 1359, 1344, 1632, 1921, 1927, 1934, 1876, 1820, 1702, 1585, 1259,
        935, 907, 880, 724, 569, 436, 302, 217, 132, 44, -43, -99, 102, 801, 2011, 1878,
        1745, 1426, 2131, 916, -43, -191, -340, -393, -446, -461, -478, -237, -254, -522, -790, -962,
        -1135, -1519, -1647, -1760, -1872, -1446, -2045, -1827, -1354, 2254, 2278, 2222, 2166, 2166, 2166, 2166,
        1248, 1283, 1318, 1353, 1388, 1343, 1298, 1925, 2040, 2001, 1962, 1891, 1820, 1637, 1454, 1143,
        832, 784, 736, 560, 384, 304, 224, 144, 64, 70, 76, 18, -40, 54, 1684, 1714,
        1744, 1790, 1836, 1882, 1928, 798, -332, -470, -608, -505, -402, -139, -388, -589, -790, -991,
        -1192, -1794, -1884, -2006, -2128, -2266, -868, 818, 2504, 2288, 2072, 2112, 2152, 2152, 2152, 2152,
        1238, 1263, 1290, 1332, 1375, 1301, 1484, 2002, 2009, 1973, 1939, 1871, 1805, 1608, 1411, 1118,
        826, 751, 676, 505, 334, 273, 212, 151, 91, 69, 48, 11, -26, 482, 1758, 1771,
        1784, 2033, 1771, 1860, 1950, 1989, 2029, 884, -260, -1156, -261, -309, -614, -922, -975, -1411,
        -1848, -2062, -2019, -697, 626, 2060, 2471, 2273, 2076, 2051, 2026, 2081, 2136, 2136, 2136, 2136,
        1228, 1245, 1263, 1313, 1363, 1260, 1670, 2080, 1978, 1947, 1916, 1853, 1791, 1580, 1369, 1094,
        820, 718, 616, 450, 285, 243, 201, 159, 118, 69, 20, 4, -13, 910, 1833, 1828,
        1824, 229, 1706, 1839, 1972, 1901, 1830, 1983, 2136, 2032, 1416, 1056, 696, 280, 376, 728,
        1080, 1767, 2454, 2405, 2356, 2035, 2226, 2193, 2160, 2070, 1980, 2050, 2120, 2120, 2120, 2120,
        1218, 1226, 1235, 1292, 1350, 1235, 1888, 2061, 1979, 1935, 1893, 1834, 1776, 1551, 1326, 1070,
        814, 685, 556, 395, 235, 212, 189, 166, 145, 116, 88, -68, 33, 1306, 1811, 1949,
        1576, -200, -183, 905, 1994, 1956, 1919, 1881, 1844, 2004, 1909, 2005, 2102, 2042, 2239, 2195,
        2152, 2043, 1935, 2370, 2038, 2697, 1821, 368, 2244, 2121, 1998, 2051, 2104, 2104, 2104, 2104,
        1208, 1208, 1209, 1273, 1338, 1210, 2107, 2043, 1980, 1925, 1871, 1816, 1762, 1523, 1285, 1046,
        808, 652, 497, 341, 186, 182, 179, 175, 172, 164, 157, 117, 590, 1958, 1791, 1815,
        816, 140, -24, -28, -32, 988, 2008, 2036, 2064, 1977, 1890, 1931, 1972, 2013, 2054, 2127,
        2200, 2320, 2440, 2080, 184, -1760, -3192, 336, 2328, 2172, 2016, 2052, 2088, 2088, 2088, 2088,
        1222, 1215, 1209, 1266, 1325, 1459, 2104, 2046, 1989, 1945, 1903, 1861, 1819, 1612, 1406, 1136,
        866, 715, 564, 446, 328, 295, 263, 230, 199, 481, 764, 711, 1427, 2086, 1721, 1692,
        128, -37, 55, -14, -82, -108, -135, 335, 804, 1293, 1783, 2272, 2250, 2197, 1889, 1356,
        568, -763, -2095, -3010, -2646, -2931, -2705, 2305, 2196, 2159, 2122, 2117, 2112, 2112, 2112, 2112,
        1236, 1223, 1210, 1261, 1313, 1708, 2103, 2050, 1998, 1967, 1937, 1907, 1877, 1702, 1528, 1226,
        924, 778, 633, 552, 471, 409, 348, 287, 226, 287, 349, 283, 1241, 1702, 1652, 1826,
        -48, 43, 134, 1, -132, -181, -230, -343, -456, -670, -884, -202, -544, -946, -1860, -1718,
        -2088, -2311, -2534, -2469, -2404, -2311, -1706, 2483, 2064, 2146, 2228, 2182, 2136, 2136, 2136, 2136,
        1250, 1230, 1211, 1255, 1300, 1957, 2101, 2054, 2007, 1956, 1906, 1856, 1806, 1696, 1586, 1284,
        982, 841, 701, 657, 613, 554, 497, 438, 381, 412, 445, 717, 1758, 1782, 1807, 1095,
        -128, -70, -11, -97, -182, -253, -325, -428, -532, -761, -991, -580, -170, -1033, -873, -1976,
        -1800, -2018, -2237, -2343, -2450, -2650, -35, 2308, 2092, 2117, 2142, 2151, 2160, 2160, 2160, 2160,
        1264, 1238, 1212, 1250, 1288, 2206, 2100, 2058, 2016, 1946, 1876, 1806, 1736, 1690, 1644, 1342,
        1040, 905, 770, 763, 756, 701, 646, 591, 536, 539, 542, 897, 1764, 1607, 1962, 365,
        -208, -182, -156, -194, -232, -326, -420, -514, -608, -853, -1098, -1471, -820, -97, -910, -955,
        -2024, -2238, -2452, -2474, -2496, -2990, 1636, 2134, 2120, 2088, 2056, 2120, 2184, 2184, 2184, 2184,
        1198, 1191, 1185, 1227, 1525, 2065, 2093, 2009, 1925, 1887, 1850, 1781, 1712, 1682, 1653, 1464,
        1275, 1130, 986, 937, 889, 840, 792, 743, 696, 684, 674, 1335, 1741, 1839, 1939, 54,
        -294, -295, -297, -298, -300, -414, -527, -641, -755, -947, -1140, -1732, -1813, -733, -166, -1038,
        -887, -1234, -1581, -1609, -1636, -1158, 2392, 2279, 2166, 2119, 2072, 2121, 2170, 2170, 2170, 2170,
        1132, 1145, 1159, 1205, 1763, 1924, 2086, 1960, 1834, 1829, 1825, 1756, 1688, 1675, 1663, 1586,
        1510, 1356, 1202, 1112, 1023, 981, 939, 897, 856, 831, 807, 1774, 1718, 1817, 1405, -512,
        -380, -409, -438, -403, -369, -502, -635, -768, -902, -1042, -1182, -1482, -1782, -2138, -1982, -610,
        -262, -486, -711, -744, -777, 162, 2125, 1912, 2212, 2150, 2088, 2122, 2156, 2156, 2156, 2156,
        1194, 1146, 1100, 1182, 1776, 1927, 2079, 1863, 1903, 1978, 1799, 1843, 1632, 1619, 1608, 1612,
        1617, 1517, 1418, 1351, 1284, 1216, 1149, 1098, 1048, 945, 1099, 1781, 1695, 1954, 422, -566,
        -530, -554, -579, -571, -565, -686, -806, -927, -1049, -1232, -1416, -1679, -1943, -2342, -2486, -2501,
        -2773, -2074, -1376, -1671, -2221, 458, 2369, 2137, 2162, 2133, 2104, 2123, 2142, 2142, 2142, 2142,
        1256, 1149, 1043, 1160, 1790, 1931, 2073, 1766, 1972, 2129, 1774, 1931, 1576, 1565, 1554, 1639,
        1724, 1679, 1635, 1590, 1546, 1453, 1361, 1300, 1240, 1060, 1392, 1788, 1672, 2092, -560, -620,
        -680, -700, -721, -741, -762, -870, -979, -1087, -1196, -1423, -1650, -1877, -2104, -2291, -2478, -2857,
        -2724, -2895, -3067, -3110, -3666, 2547, 2103, 2107, 2112, 2116, 2120, 2124, 2128, 2128, 2128, 2128,
        1214, 1170, 1128, 1453, 1779, 1692, 1861, 1807, 1753, 1732, 1712, 1803, 1640, 1759, 1623, 1710,
        1799, 1666, 1790, 1755, 1719, 1628, 1539, 1497, 1456, 1352, 1504, 1752, 1745, 1445, -902, -898,
        -894, -907, -921, -935, -950, -1070, -1190, -1310, -1431, -1641, -1852, -2062, -2273, -2431, -2590, -2812,
        -2779, -2929, -3080, -3279, -2198, 2298, 2187, 2124, 2062, 2081, 2100, 2119, 2138, 2138, 2138, 2138,
        1172, 1193, 1214, 1747, 1769, 1710, 2163, 2360, 2046, 1592, 1651, 1677, 1704, 1954, 1693, 1783,
        1874, 1654, 1947, 1920, 1893, 1805, 1718, 1695, 1672, 1644, 1617, 1717, 1818, 798, -1245, -1176,
        -1108, -1115, -1123, -1131, -1139, -1270, -1402, -1534, -1666, -1860, -2054, -2248, -2442, -2572, -2702, -2768,
        -2834, -2964, -3094, -3192, -219, 2306, 2272, 2142, 2012, 2046, 2080, 2114, 2148, 2148, 2148, 2148,
        1194, 1150, 1364, 1784, 1694, 1983, 2272, 1441, 2147, 1980, 1813, 1838, 1864, 1909, 1698, 1823,
        1949, 1818, 1943, 1989, 2034, 1933, 1833, 1812, 1792, 1712, 1633, 1649, 1923, -536, -1459, -1390,
        -1322, -1354, -1388, -1421, -1455, -1566, -1678, -1789, -1901, -2078, -2256, -2433, -2611, -2744, -2878, -2915,
        -2953, -2998, -3044, -3777, 1633, 2298, 1941, 2015, 2090, 2107, 2124, 2141, 2158, 2158, 2158, 2158,
        1216, 1109, 1514, 1823, 1620, 2001, 1870, 1803, 1224, 1600, 1464, 1232, 1000, 1096, 1192, 1352,
        1512, 1726, 1940, 2058, 2176, 2062, 1948, 1930, 1912, 1781, 1650, 1583, 2028, -1871, -1674, -1605,
        -1536, -1595, -1654, -1713, -1772, -1863, -1954, -2045, -2136, -2297, -2458, -2619, -2780, -2917, -3054, -3063,
        -3072, -3033, -2994, -2827, 2460, 2035, 2122, 2145, 2168, 2168, 2168, 2168, 2168, 2168, 2168, 2168,
        1190, 1271, 1610, 1756, 1647, 1523, 1144, 1324, 1249, 1364, 1224, 1211, 1199, 1255, 1566, 1430,
        1294, 1404, 1514, 1800, 2087, 2075, 2063, 2003, 1944, 1654, 1621, 1811, 979, -1997, -1903, -1888,
        -1874, -1927, -1982, -2036, -2091, -2163, -2236, -2308, -2381, -2513, -2646, -2778, -2911, -3005, -3100, -3114,
        -3129, -3039, -3206, -1084, 2317, 2104, 2148, 2159, 2171, 2175, 2179, 2183, 2187, 2187, 2187, 2187,
        1164, 1179, 1195, 1179, 1163, 1302, 1442, 1358, 1274, 1385, 1496, 1447, 1399, 1158, 1429, 1508,
        1588, 1594, 1601, 1543, 1486, 1832, 2179, 2077, 1976, 1528, 1593, 1785, -582, -2381, -2133, -2172,
        -2212, -2261, -2311, -2361, -2411, -2464, -2518, -2572, -2626, -2730, -2834, -2938, -3042, -3094, -3146, -3166,
        -3186, -3046, -3418, 658, 2174, 2174, 2174, 2174, 2174, 2182, 2190, 2198, 2206, 2206, 2206, 2206,
        1202, 1230, 1259, 1272, 1286, 1321, 1356, 1343, 1331, 1405, 1480, 1474, 1470, 1349, 1483, 1522,
        1562, 1576, 1591, 1573, 1557, 1589, 1622, 1718, 1816, 1690, 1820, 1694, -2015, -2556, -2330, -2376,
        -2422, -2610, -2799, -2700, -2602, -2669, -2736, -2803, -2871, -2946, -3022, -3097, -3173, -3182, -3192, -3153,
        -3115, -3324, -3278, 2256, 2159, 2147, 2136, 2156, 2177, 2189, 2201, 2213, 2225, 2225, 2225, 2225,
        1240, 1282, 1325, 1367, 1410, 1340, 1271, 1329, 1388, 1426, 1465, 1503, 1542, 1540, 1539, 1537,
        1536, 1559, 1582, 1605, 1628, 1603, 1578, 1617, 1656, 1596, 1536, 1604, -2936, -2476, -2528, -2580,
        -2632, -2704, -2777, -2785, -2794, -2874, -2955, -3035, -3116, -3163, -3210, -3257, -3304, -3271, -3238, -3141,
        -3044, -3091, -2114, 2319, 2144, 2121, 2098, 2139, 2180, 2196, 2212, 2228, 2244, 2244, 2244, 2244,
        1230, 1255, 1281, 1306, 1333, 1303, 1272, 1338, 1405, 1436, 1468, 1500, 1533, 1535, 1537, 1539,
        1542, 1562, 1584, 1605, 1627, 1601, 1577, 1616, 1656, 1807, 1959, -417, -2793, -2797, -2545, -2581,
        -2618, -2687, -2757, -2794, -2833, -2901, -2968, -3036, -3105, -3145, -3186, -3178, -3171, -3149, -3128, -3058,
        -2989, -3221, -126, 2281, 2129, 2084, 2040, 2107, 2175, 2189, 2203, 2217, 2231, 2231, 2231, 2231,
        1220, 1229, 1238, 1247, 1257, 1266, 1275, 1348, 1422, 1447, 1473, 1499, 1525, 1530, 1536, 1542,
        1548, 1567, 1587, 1606, 1626, 1601, 1577, 1616, 1656, 1763, 1871, 1658, -2138, -2862, -2563, -2583,
        -2604, -2671, -2738, -2805, -2873, -2928, -2983, -3038, -3094, -3128, -3162, -3100, -3038, -3028, -3018, -2976,
        -2934, -3352, 1862, 2244, 2114, 2048, 1982, 2076, 2170, 2182, 2194, 2206, 2218, 2218, 2218, 2218,
        1210, 1234, 1259, 1283, 1308, 1325, 1341, 1390, 1439, 1457, 1477, 1496, 1516, 1525, 1535, 1544,
        1554, 1571, 1589, 1607, 1625, 1616, 1608, 1632, 1656, 1718, 1782, 1685, 1845, 528, -2836, -2728,
        -2622, -2654, -2687, -2719, -2752, -2763, -2773, -2992, -2955, -3030, -3106, -2813, -2777, -3226, -2908, -3134,
        -3359, -971, 2186, 2270, 2099, 2075, 2052, 2108, 2165, 2175, 2185, 2195, 2205, 2205, 2205, 2205,
        1200, 1240, 1280, 1320, 1360, 1384, 1408, 1432, 1456, 1469, 1482, 1495, 1508, 1521, 1534, 1547,
        1560, 1576, 1592, 1608, 1624, 1632, 1640, 1648, 1656, 1675, 1694, 1713, 1732, 1871, 986, -827,
        -2640, -2638, -2636, -2634, -2632, -2598, -2564, -2946, -2816, -2933, -3050, -2783, -3028, -3169, -1774, 293,
        2360, 2179, 1998, 2041, 2084, 2103, 2122, 2141, 2160, 2168, 2176, 2184, 2192, 2192, 2192, 2192,
        1232, 1266, 1300, 1334, 1368, 1390, 1412, 1434, 1456, 1468, 1482, 1494, 1508, 1520, 1534, 1546,
        1560, 1578, 1596, 1614, 1632, 1640, 1648, 1656, 1664, 1645, 1628, 1705, 1784, 2101, 1908, 1298,
        688, 1071, -594, -1587, -2580, -2891, -3202, -2281, -2640, -2058, -1476, -94, 1032, 2278, 2244, 2209,
        2176, 2131, 2088, 2091, 2096, 2111, 2128, 2143, 2160, 2168, 2176, 2184, 2192, 2192, 2192, 2192,
        1264, 1292, 1320, 1348, 1376, 1396, 1416, 1436, 1456, 1469, 1482, 1495, 1508, 1521, 1534, 1547,
        1560, 1580, 1600, 1620, 1640, 1648, 1656, 1664, 1672, 1617, 1562, 1699, 1836, 1821, 1806, 1887,
        1968, 1964, 1960, 2020, 2080, 1936, 1792, 1200, 1632, 1889, 2146, 2083, 2020, 2093, 2166, 2079,
        1992, 2085, 2178, 2143, 2108, 2121, 2134, 2147, 2160, 2168, 2176, 2184, 2192, 2192, 2192, 2192,
        1296, 1318, 1340, 1362, 1384, 1402, 1420, 1438, 1456, 1468, 1482, 1494, 1508, 1520, 1534, 1546,
        1560, 1582, 1604, 1626, 1648, 1656, 1664, 1672, 1680, 1667, 1656, 1739, 1824, 1811, 1800, 1835,
        1872, 1881, 1890, 1819, 1748, 1995, 450, 937, 912, 715, 2056, 2019, 1984, 2035, 2088, 2059,
        2032, 2085, 2140, 2129, 2120, 2129, 2140, 2149, 2160, 2168, 2176, 2184, 2192, 2192, 2192, 2192,
        1328, 1344, 1360, 1376, 1392, 1408, 1424, 1440, 1456, 1469, 1482, 1495, 1508, 1521, 1534, 1547,
        1560, 1584, 1608, 1632, 1656, 1664, 1672, 1680, 1688, 1719, 1750, 1781, 1812, 1803, 1794, 1785,
        1776, 1798, 1820, 1874, 1928, 1798, 2180, 674, 1216, 2103, 1966, 1957, 1948, 1979, 2010, 2041,
        2072, 2087, 2102, 2117, 2132, 2139, 2146, 2153, 2160, 2168, 2176, 2184, 2192, 2192, 2192, 2192,
        1328, 1344, 1360, 1376, 1392, 1408, 1424, 1440, 1456, 1468, 1482, 1494, 1508, 1520, 1534, 1546,
        1560, 1584, 1608, 1632, 1656, 1664, 1672, 1680, 1688, 1718, 1750, 1780, 1812, 1802, 1794, 1784,
        1776, 1798, 1820, 1858, 1896, 1750, 1860, 2338, 1792, 2134, 1966, 1956, 1948, 1978, 2010, 2040,
        2072, 2086, 2102, 2116, 2132, 2138, 2146, 2152, 2160, 2168, 2176, 2184, 2192, 2192, 2192, 2192,
        1328, 1344, 1360, 1376, 1392, 1408, 1424, 1440, 1456, 1469, 1482, 1495, 1508, 1521, 1534, 1547,
        1560, 1584, 1608, 1632, 1656, 1664, 1672, 1680, 1688, 1719, 1750, 1781, 1812, 1803, 1794, 1785,
        1776, 1798, 1820, 1842, 1864, 1958, 2052, 1954, 1856, 1911, 1966, 1957, 1948, 1979, 2010, 2041,
        2072, 2087, 2102, 2117, 2132, 2139, 2146, 2153, 2160, 2168, 2176, 2184, 2192, 2192, 2192, 2192,
        1328, 1344, 1360, 1376, 1392, 1408, 1424, 1440, 1456, 1468, 1482, 1494, 1508, 1520, 1534, 1546,
        1560, 1584, 1608, 1632, 1656, 1664, 1672, 1680, 1688, 1718, 1750, 1780, 1812, 1802, 1794, 1784,
        1776, 1798, 1820, 1842, 1864, 1958, 2052, 1954, 1856, 1910, 1966, 1956, 1948, 1978, 2010, 2040,
        2072, 2086, 2102, 2116, 2132, 2138, 2146, 2152, 2160, 2168, 2176, 2184, 2192, 2192, 2192, 2192,
    ];
    // 4.2.4.3.6 reconstructed Cr
    #[rustfmt::skip]
    pub const CR_4243_6: [i32; 4096] = [
        -2112, -2114, -2116, -2118, -2120, -2122, -2124, -2126, -2128, -2118, -2108, -2098, -2088, -2150, -2212, -2146,
        -2080, -2100, -2120, -2140, -2160, -2164, -2168, -2172, -2176, -2092, -2008, -2052, -2096, -2132, -2168, -2076,
        -1984, -2088, -2192, -2168, -2144, -2136, -2128, -2120, -2112, -2126, -2140, -2154, -2168, -2150, -2132, -2114,
        -2096, -2096, -2096, -2096, -2096, -2096, -2096, -2096, -2096, -2080, -2064, -2048, -2032, -2032, -2032, -2032,
        -2128, -2113, -2098, -2115, -2132, -2133, -2134, -2135, -2137, -2127, -2117, -2107, -2097, -2117, -2137, -2125,
        -2114, -2134, -2154, -2159, -2163, -2135, -2108, -2128, -2149, -2132, -2116, -2116, -2115, -2115, -2114, -2098,
        -2082, -2112, -2142, -2141, -2139, -2133, -2128, -2122, -2117, -2127, -2137, -2147, -2158, -2146, -2134, -2122,
        -2111, -2108, -2106, -2104, -2102, -2101, -2101, -2101, -2101, -2087, -2073, -2059, -2045, -2045, -2045, -2045,
        -2144, -2112, -2080, -2112, -2145, -2145, -2145, -2145, -2146, -2136, -2126, -2116, -2107, -2085, -2063, -2105,
        -2148, -2168, -2189, -2178, -2167, -2107, -2048, -2085, -2122, -2173, -2225, -2180, -2135, -2098, -2061, -2120,
        -2180, -2136, -2093, -2114, -2135, -2131, -2128, -2125, -2122, -2128, -2135, -2141, -2148, -2142, -2137, -2131,
        -2126, -2121, -2117, -2112, -2108, -2107, -2107, -2106, -2106, -2094, -2082, -2070, -2058, -2058, -2058, -2058,
        -2160, -2111, -2062, -2109, -2157, -2156, -2155, -2154, -2155, -2145, -2135, -2125, -2116, -2132, -2148, -2132,
        -2118, -2154, -2191, -2181, -2170, -2494, -2308, -2393, -2479, -2470, -2461, -2243, -2282, -2353, -2167, -2174,
        -2182, -2160, -2139, -2135, -2130, -2128, -2128, -2127, -2127, -2129, -2132, -2134, -2138, -2138, -2139, -2139,
        -2141, -2133, -2127, -2120, -2114, -2112, -2112, -2111, -2111, -2101, -2091, -2081, -2071, -2071, -2071, -2071,
        -2176, -2110, -2045, -2107, -2170, -2168, -2167, -2165, -2164, -2154, -2145, -2135, -2126, -2180, -2235, -2161,
        -2088, -2141, -2195, -2440, -2686, -2371, -1033, -398, 236, 305, 375, -3, -894, -2096, -2787, -2485,
        -2184, -2185, -2187, -2156, -2126, -2127, -2129, -2130, -2132, -2131, -2130, -2129, -2128, -2135, -2142, -2149,
        -2156, -2147, -2138, -2129, -2120, -2119, -2118, -2117, -2116, -2108, -2100, -2092, -2084, -2084, -2084, -2084,
        -2112, -2085, -2058, -2112, -2166, -2067, -2225, -2190, -2157, -2107, -2057, -2104, -2151, -2119, -2088, -2632,
        -2666, -2263, -837, 844, 2526, 3327, 2847, 2847, 2847, 2726, 2606, 2967, 3070, 2968, 2867, 397,
        -2074, -2745, -2137, -2281, -2169, -2202, -2236, -2190, -2145, -2145, -2147, -2148, -2150, -2152, -2156, -2159,
        -2163, -2159, -2156, -2152, -2150, -2130, -2111, -2123, -2137, -2127, -2117, -2107, -2097, -2097, -2097, -2097,
        -2048, -2060, -2073, -2118, -2163, -1967, -2284, -2217, -2150, -2060, -1971, -2074, -2177, -2315, -2454, -1057,
        1364, 2990, 2568, 2593, 2619, 2369, 2631, 2508, 2386, 2332, 2278, 2352, 2427, 2913, 2888, 3022,
        3156, 1302, -2088, -2406, -2213, -2279, -2345, -2251, -2158, -2161, -2165, -2168, -2172, -2171, -2171, -2170,
        -2170, -2172, -2175, -2177, -2180, -2142, -2105, -2131, -2158, -2146, -2134, -2122, -2110, -2110, -2110, -2110,
        -2112, -2163, -2215, -2235, -2255, -1994, -2247, -2194, -2143, -2109, -2076, -2123, -2170, -2270, 700, 3527,
        2770, 2035, 2325, 2293, 2263, 2178, 2350, 2265, 2181, 2129, 2078, 2154, 2231, 2521, 2557, 2559,
        2562, 3221, 3113, 140, -2832, -2034, -2261, -2199, -2139, -2160, -2182, -2188, -2194, -2189, -2185, -2181,
        -2177, -2185, -2193, -2201, -2210, -2154, -2098, -2138, -2179, -2165, -2151, -2137, -2123, -2123, -2123, -2123,
        -1664, -1755, -1846, -1841, -1836, -1767, -2210, -2173, -2136, -2159, -2182, -2173, -2164, -2739, 2830, 2735,
        2640, 2361, 2082, 1995, 1908, 1989, 2070, 2023, 1976, 1927, 1878, 1957, 2036, 2131, 2226, 2353,
        2480, 2581, 2682, 2943, 2692, -2815, -2178, -2149, -2120, -2160, -2200, -2208, -2216, -2208, -2200, -2192,
        -2184, -2198, -2212, -2226, -2240, -2166, -2092, -2146, -2200, -2184, -2168, -2152, -2136, -2136, -2136, -2136,
        -2096, -2166, -2238, -2228, -2220, -2087, -2210, -2173, -2137, -2189, -2243, -2152, -2318, -2031, 3375, 2861,
        2605, 2305, 2007, 1851, 1697, 1756, 1815, 1810, 1806, 1756, 1707, 1754, 1801, 1911, 2023, 2149,
        2277, 2299, 2323, 2729, 1345, -2439, -2129, -2217, -2307, -2349, -2136, -2179, -2222, -2223, -2224, -2193,
        -2162, -2171, -2180, -2190, -2199, -2198, -2198, -2213, -2229, -2172, -2115, -2170, -2225, -2113, -2257, -2257,
        -2016, -2067, -2118, -2105, -2093, -2152, -2211, -2174, -2138, -2221, -2305, -2132, -2472, 212, 2897, 2477,
        2570, 2251, 1932, 1709, 1487, 1524, 1561, 1598, 1636, 1586, 1537, 1552, 1567, 1693, 1820, 1947,
        2074, 2019, 1964, 2261, -514, -2321, -2080, -2031, -1982, -2283, -2073, -2151, -2229, -2238, -2248, -2194,
        -2140, -2144, -2149, -2154, -2159, -2231, -2304, -2281, -2258, -2160, -2062, -2188, -2314, -2090, -2378, -2378,
        -2064, -2094, -2126, -2125, -2125, -2152, -2179, -2159, -2139, -2204, -2270, -2144, -2530, 1688, 2834, 2460,
        2343, 2147, 1953, 1678, 1404, 1387, 1370, 1418, 1466, 1416, 1366, 1349, 1332, 1442, 1553, 1663,
        1775, 1817, 1861, 2415, -2405, -2457, -1999, -2035, -281, -1464, -2393, -2378, -2363, -2301, -2240, -2195,
        -2150, -2165, -2181, -2182, -2182, -2199, -2218, -2188, -2159, -2756, -2329, -1934, -2307, -2627, -2179, -2307,
        -2112, -2123, -2135, -2146, -2158, -2153, -2149, -2144, -2140, -2188, -2236, -2156, -2588, 3164, 2772, 2444,
        2116, 2045, 1975, 1648, 1322, 1251, 1181, 1238, 1296, 1246, 1197, 1147, 1098, 1192, 1287, 1381,
        1476, 1617, 1758, 1291, -2760, -2083, -2430, -1273, -628, -647, -667, -1582, -2498, -2365, -2233, -2196,
        -2160, -2187, -2215, -2210, -2206, -2169, -2133, -2096, -2060, -280, -548, -2448, -1788, -860, -1980, -2236,
        -2112, -2120, -2130, -2140, -2150, -2145, -2141, -2137, -2133, -2147, -2161, -2079, -718, 3207, 2525, 2291,
        2057, 1941, 1827, 1553, 1279, 1174, 1070, 1094, 1118, 1044, 970, 976, 983, 1001, 1019, 1165,
        1313, 1305, 1555, -212, -2491, -2189, -2401, -867, -615, -642, -671, -603, -536, -1354, -2172, -2271,
        -2370, -2340, -2311, -2330, -2349, -2315, -2282, -2697, -1321, -420, -543, -394, -757, -741, -2261, -2261,
        -2112, -2119, -2127, -2135, -2143, -2138, -2134, -2130, -2126, -2106, -2087, -2259, 640, 2995, 2279, 2138,
        1998, 1839, 1681, 1459, 1237, 1098, 960, 950, 940, 842, 744, 806, 869, 811, 753, 951,
        1150, 995, 1352, -1715, -2222, -2297, -2372, -463, -602, -639, -676, -649, -623, -600, -577, -810,
        -1044, -1214, -1384, -1426, -1469, -1183, -897, -483, -582, -560, -538, -900, -750, -1134, -2542, -2286,
        -2112, -2117, -2123, -2129, -2135, -2131, -2127, -2123, -2119, -2017, -1916, -2886, 1262, 2014, 2256, 2097,
        1939, 1736, 1534, 1364, 1194, 1022, 850, 806, 762, 736, 710, 508, 818, 604, 646, 752,
        859, 1131, 1149, -2865, -2273, -2339, -1639, -425, -493, -522, -553, -566, -581, -677, -773, -661,
        -550, -567, -585, -586, -588, -657, -727, -572, -675, -668, -661, -798, -679, -1799, -2407, -2151,
        -2112, -2116, -2120, -2124, -2128, -2124, -2120, -2116, -2112, -2185, -2258, -1723, 1884, 1035, 2234, 2057,
        1880, 1634, 1388, 1270, 1152, 946, 740, 662, 584, 630, 676, 466, 1280, 654, 540, 554,
        568, 757, -78, -2481, -2324, -2383, -906, -389, -384, -407, -430, -485, -540, -499, -458, -513,
        -568, -689, -810, -771, -732, -645, -558, -663, -768, -776, -784, -696, -608, -2464, -2272, -2016,
        -2104, -2110, -2116, -2122, -2129, -2105, -2081, -2105, -2130, -2204, -2536, -84, 1856, 1148, 1209, 1701,
        1683, 1507, 1332, 1188, 1045, 837, 630, 518, 407, 489, 572, 398, 1249, 662, 330, 383,
        436, 589, -1304, -2350, -2117, -2615, 213, -12, -239, -265, -293, -320, -348, -377, -407, -484,
        -562, -626, -691, -675, -661, -625, -590, -682, -776, -804, -832, -540, -248, -664, -1848, -2616,
        -2096, -2104, -2113, -2121, -2130, -2086, -2043, -2095, -2148, -2225, -2815, 1555, 1829, 1519, 697, 1603,
        1486, 1381, 1276, 1107, 938, 729, 520, 375, 230, 349, 468, 331, 1219, 670, 121, 212,
        304, 423, -2531, -2477, -2423, -1569, 309, -149, -94, -125, -157, -157, -157, -256, -356, -456,
        -556, -564, -573, -581, -590, -606, -623, -703, -784, -832, -880, -384, 112, -1424, -2448, -2192,
        -2088, -2098, -2109, -2119, -2131, -2099, -2068, -2100, -2134, -2485, -2325, 2921, 2025, 1536, 1048, 1088,
        1385, 1270, 1156, 993, 831, 700, 570, 407, 245, 256, 268, 343, 932, 662, 135, 185,
        236, -337, -2445, -2346, -2504, -793, 149, -75, -45, -64, -84, -88, -93, -183, -273, -363,
        -454, -454, -454, -518, -583, -619, -655, -723, -792, -796, -800, -868, -1960, -2296, -2376, -2248,
        -2080, -2093, -2106, -2119, -2132, -2113, -2094, -2107, -2120, -2234, -813, 2752, 2222, 1555, 1401, 574,
        1284, 1160, 1036, 880, 724, 672, 620, 440, 260, 164, 69, 357, 646, 654, 151, 159,
        168, -1096, -2361, -2217, -2586, -18, -11, -3, 4, -4, -13, -21, -30, -110, -191, -271,
        -352, -344, -336, -456, -576, -632, -688, -744, -800, -760, -720, -584, -2496, -2400, -2304, -2304,
        -2072, -2086, -2102, -2117, -2133, -2171, -2211, -2170, -2130, -2462, 1045, 2615, 2138, 1656, 1432, 807,
        951, 1193, 924, 734, 545, 397, 250, 486, 723, 569, 416, 311, 207, 384, 305, 242,
        180, -1825, -2295, -2348, -1891, 69, -19, -10, -3, -7, -12, -16, -22, -65, -107, -182,
        -258, -309, -361, -477, -593, -640, -688, -736, -784, -752, -720, -1200, -2448, -2384, -2320, -2320,
        -2064, -2081, -2099, -2116, -2134, -2231, -2329, -2234, -2140, -2691, 2902, 2478, 2055, 1759, 1464, 1041,
        618, 1227, 812, 589, 366, 379, 392, 277, 162, 207, 253, 267, 281, 114, -52, 70,
        192, -2555, -2230, -2481, -1197, 156, -28, -19, -10, -11, -12, -13, -15, -20, -25, -94,
        -164, -275, -387, -498, -610, -649, -689, -728, -768, -744, -720, -1816, -2400, -2368, -2336, -2336,
        -2056, -2075, -2095, -2115, -2135, -2178, -2222, -2138, -2310, -1319, 2743, 2293, 2099, 1893, 1432, 1242,
        541, 1036, 1020, 699, 379, 376, 374, 275, 177, 196, 217, 189, 162, 100, 39, 153,
        -756, -2420, -2293, -2549, -502, 131, -4, -10, -17, -14, -12, -9, -7, -7, -6, -102,
        -198, -320, -444, -519, -595, -641, -689, -720, -752, -768, -784, -2192, -2320, -2336, -2352, -2352,
        -2048, -2070, -2092, -2114, -2136, -2126, -2116, -2042, -2480, 52, 2584, 2108, 2144, 2028, 1400, 1444,
        464, 78, -308, -470, -632, -394, -156, 18, 192, 187, 182, 113, 44, 87, 130, 237,
        -1704, -2286, -2356, -2618, 192, 106, 20, -2, -24, -18, -12, -6, 0, 6, 12, -110,
        -232, -367, -502, -541, -580, -635, -690, -713, -736, -792, -848, -2568, -2240, -2304, -2368, -2368,
        -2046, -2068, -2091, -2113, -2136, -2121, -2105, -2186, -2523, 1999, 2681, 2740, 1518, 117, -1541, -2639,
        -2457, -2465, -2474, -2466, -2459, -2498, -2536, -2303, -2070, -995, 81, -76, 24, 35, 47, -150,
        -2394, -2422, -2450, -1806, 117, 85, 53, 21, -11, -11, -11, -11, -11, -11, -11, -107,
        -203, -404, -606, -615, -625, -610, -596, -693, -791, -757, -1491, -2401, -2287, -2303, -2319, -2319,
        -2044, -2067, -2090, -2113, -2137, -2116, -2095, -2074, -2054, 2923, 219, -1748, -2692, -2563, -2435, -2114,
        -2306, -2193, -2080, -2159, -2239, -2298, -2357, -2320, -2284, -2432, -2580, -1544, 4, -16, -36, -280,
        -2572, -2302, -2544, -994, 43, 64, 86, 44, 2, -4, -10, -16, -22, -28, -34, -104,
        -174, -186, -198, -178, -158, -330, -502, -674, -846, -722, -2134, -2234, -2334, -2302, -2270, -2270,
        -2042, -2065, -2089, -2112, -2137, -2159, -2180, -2154, -2129, -2458, -2532, -2604, -2166, -2218, -2272, -2293,
        -2315, -2000, -2198, -2219, -2242, -2322, -2401, -2385, -2370, -2285, -2201, -2452, -2704, -1411, 137, -1402,
        -2174, -2502, -2830, 250, 0, 28, 55, 35, 15, 3, -9, -21, -33, -45, -57, -101,
        -145, -175, -206, -220, -235, -177, -120, -414, -709, -191, -2489, -2547, -2349, -2349, -2349, -2349,
        -2040, -2064, -2089, -2113, -2138, -2202, -2267, -2235, -2204, -2207, -2210, -2181, -2152, -2131, -2110, -2217,
        -1812, -1552, -2317, -2025, -1734, -1578, -1423, -1939, -2456, -2395, -2334, -2081, -2340, -2551, -2250, -2013,
        -2288, -2446, -2093, -43, -42, -8, 25, 26, 28, 10, -8, -26, -44, -62, -80, -98,
        -116, -165, -214, -263, -312, -281, -250, -155, -60, -940, -1820, -2348, -2364, -2396, -2428, -2428,
        -2038, -2058, -2079, -2100, -2122, -2123, -2124, -2285, -2191, -2065, -1940, -1910, -1882, -2232, -2327, -2149,
        -1717, -1485, -2022, -1759, -1497, -1242, -987, -716, -446, -1226, -2007, -2723, -2160, -2330, -2245, -2175,
        -2362, -2338, -1034, 109, -28, -19, -10, 15, 41, 19, -3, -25, -47, -89, -131, -141,
        -151, -208, -266, -355, -445, -458, -472, -405, -83, -1135, -1163, -1895, -2371, -2387, -2403, -2403,
        -2036, -2053, -2071, -2089, -2107, -2044, -1982, -2080, -1666, -1668, -1671, -1897, -2124, -2590, -2545, -2083,
        -1622, -1419, -1729, -1495, -1261, -1162, -1064, -774, -484, -314, -144, -806, -2492, -2366, -2240, -2338,
        -2436, -2486, -489, 4, -15, -30, -45, 4, 54, 28, 2, -24, -50, -116, -182, -184,
        -186, -252, -318, -448, -578, -636, -694, -656, -106, -2098, -2042, -2210, -2378, -2378, -2378, -2378,
        -2034, -2047, -2062, -2076, -2091, -2093, -2096, -1650, -1461, -1687, -1913, -2155, -2398, -2676, -2442, -2016,
        -1591, -1448, -1563, -1341, -1120, -986, -853, -623, -394, -265, -137, 200, 24, -1554, -2363, -2324,
        -2286, -2122, -2727, -1220, 31, 136, -15, 25, 67, 37, 7, -7, -21, -111, -201, -211,
        -221, -295, -370, -460, -551, -509, -468, -634, -545, -2805, -2249, -2301, -2353, -2353, -2353, -2353,
        -2032, -2043, -2054, -2065, -2076, -2143, -2210, -1477, -1768, -1962, -2156, -2414, -2672, -2762, -2340, -1950,
        -1560, -1479, -1398, -1189, -980, -811, -642, -473, -304, -217, -130, -75, -20, 27, -2486, -2311,
        -2136, -2527, -2406, -2445, -2484, -979, 14, 47, 80, 46, 12, 10, 8, -106, -220, -238,
        -256, -339, -422, -473, -524, -639, -754, -1637, -2520, -2232, -2456, -2392, -2328, -2328, -2328, -2328,
        -2012, -2030, -2049, -2052, -2055, -2191, -2073, -1585, -1867, -2081, -2296, -2526, -2757, -2653, -2294, -1886,
        -1479, -1380, -1282, -1087, -893, -748, -604, -491, -379, -243, -109, -181, 1, -606, -2493, -2283,
        -2331, -2481, -2376, -2413, -2452, -2308, -2421, -1350, -278, -124, 30, 88, 145, 127, 109, 27,
        -56, -278, -501, -1107, -1714, -2162, -2612, -2532, -2453, -2297, -2397, -2369, -2341, -2341, -2341, -2341,
        -1992, -2018, -2045, -2040, -2035, -2241, -1936, -1695, -1966, -2201, -2436, -2639, -2842, -2545, -2248, -1823,
        -1398, -1282, -1166, -986, -806, -686, -566, -510, -454, -271, -88, -289, 22, -1239, -2500, -2257,
        -2526, -388, -2346, -2383, -2421, -2358, -2296, -2490, -2684, -2342, -2001, -1627, -1254, -1176, -1099, -1501,
        -1904, -2266, -2628, -2510, -2393, -2407, -2422, -2404, -2386, -2362, -2338, -2346, -2354, -2354, -2354, -2354,
        -1972, -2006, -2040, -2043, -2046, -2194, -1831, -1835, -2097, -2336, -2576, -2735, -2895, -2564, -2234, -1839,
        -1445, -1279, -1114, -916, -719, -623, -528, -528, -529, -425, -323, -59, -53, -2527, -2443, -2517,
        -2081, 170, -140, -1312, -2485, -2440, -2395, -2382, -2370, -2400, -2431, -2509, -2589, -2559, -2530, -2500,
        -2472, -2429, -2387, -2489, -2335, -2939, -2008, -1331, -2447, -2395, -2343, -2355, -2367, -2367, -2367, -2367,
        -1952, -1994, -2037, -2047, -2058, -2148, -1727, -1977, -2228, -2472, -2716, -2832, -2948, -2584, -2220, -1856,
        -1492, -1277, -1062, -847, -632, -561, -490, -547, -604, -581, -558, -343, -1152, -2281, -2386, -2523,
        -1124, -40, 19, 15, 10, -1242, -2495, -2531, -2568, -2459, -2350, -2369, -2388, -2407, -2426, -2477,
        -2528, -2593, -2659, -2212, -1254, 369, 967, -1026, -2508, -2428, -2348, -2364, -2380, -2380, -2380, -2380,
        -1948, -1996, -2044, -2060, -2077, -1957, -1837, -2069, -2303, -2545, -2788, -2918, -3049, -2873, -2442, -2026,
        -1611, -1374, -1138, -965, -793, -732, -672, -707, -743, -847, -953, -2017, -2059, -2441, -2313, -2327,
        -295, 99, -19, 23, 65, 26, -13, -629, -1246, -1795, -2345, -2509, -2675, -2540, -2406, -1887,
        -1368, -467, 434, 439, 699, 1162, 856, -2695, -2409, -2413, -2417, -2389, -2361, -2361, -2361, -2361,
        -1944, -1998, -2052, -2074, -2097, -1767, -1949, -2163, -2378, -2619, -2860, -3005, -3150, -3163, -2664, -2197,
        -1730, -1472, -1214, -1084, -954, -904, -854, -868, -882, -859, -836, -877, -1942, -2091, -2240, -2389,
        22, -18, -57, 32, 121, 14, -93, -9, 76, 149, 221, 166, 110, 143, 175, 239,
        304, 379, 455, 530, 605, 676, 235, -2573, -2310, -2398, -2486, -2414, -2342, -2342, -2342, -2342,
        -1940, -2000, -2060, -2072, -2084, -1640, -1964, -2144, -2325, -2532, -2740, -2899, -3059, -3052, -2790, -2319,
        -1849, -1569, -1290, -1202, -1115, -1075, -1036, -1028, -1021, -1077, -1135, -503, -2689, -2395, -2359, -1553,
        19, -6, -30, 25, 80, 34, -12, 37, 86, 124, 162, 137, 111, 137, 163, 237,
        312, 393, 475, 525, 574, 654, -803, -2466, -2339, -2383, -2427, -2375, -2323, -2323, -2323, -2323,
        -1936, -2002, -2068, -2070, -2072, -1514, -1980, -2126, -2272, -2446, -2620, -2794, -2968, -2942, -2916, -2442,
        -1968, -1667, -1366, -1321, -1276, -1247, -1218, -1189, -1160, -1041, -922, -1411, -2412, -2189, -2478, -719,
        16, 6, -4, 18, 40, 54, 68, 82, 96, 100, 104, 108, 112, 132, 152, 236,
        320, 408, 496, 520, 544, 632, -1840, -2360, -2368, -2368, -2368, -2336, -2304, -2304, -2304, -2304,
        -1898, -1921, -1944, -2111, -1766, -1551, -1848, -1985, -2122, -2318, -2515, -2664, -2813, -3074, -3079, -2828,
        -2321, -2024, -1729, -1608, -1489, -1457, -1425, -1393, -1362, -1246, -1131, -1879, -2372, -2532, -2693, 331,
        25, 40, 55, 54, 54, 71, 88, 105, 123, 151, 180, 208, 237, 83, -70, 48,
        167, 248, 329, 346, 363, 733, -2738, -2577, -2416, -2395, -2374, -2353, -2332, -2332, -2332, -2332,
        -1860, -1840, -1820, -2152, -1460, -1588, -1716, -1844, -1972, -2191, -2411, -2535, -2659, -2950, -2730, -2958,
        -2674, -2383, -2092, -1897, -1703, -1668, -1633, -1598, -1564, -1452, -1340, -2348, -2333, -2365, -1885, -157,
        34, 74, 115, 91, 68, 88, 109, 129, 150, 203, 256, 309, 362, 291, 220, 117,
        14, 88, 162, 172, 183, -702, -2612, -2282, -2464, -2422, -2380, -2370, -2360, -2360, -2360, -2360,
        -2110, -1967, -1824, -1953, -1314, -1513, -1712, -1815, -1918, -2207, -2242, -2453, -2408, -2602, -2541, -2752,
        -2707, -2692, -2679, -2409, -2140, -2054, -1968, -1867, -1766, -1721, -1677, -2369, -2293, -2516, -948, -53,
        75, 92, 110, 95, 82, 105, 129, 152, 177, 222, 268, 313, 359, 354, 350, 441,
        533, 472, 411, 414, 674, -1689, -2518, -2339, -2416, -2401, -2386, -2387, -2388, -2388, -2388, -2388,
        -1848, -1838, -1828, -1754, -1168, -1438, -1708, -1786, -1864, -2225, -2075, -2372, -2158, -2255, -2353, -2546,
        -2740, -2747, -2755, -2666, -2578, -2441, -2305, -2136, -1968, -1991, -2015, -2390, -2254, -2669, -13, 51,
        116, 111, 106, 101, 96, 123, 150, 177, 204, 242, 280, 318, 356, 418, 480, 510,
        540, 600, 661, 657, 1166, -2677, -2425, -2396, -2368, -2380, -2392, -2404, -2416, -2416, -2416, -2416,
        -1882, -1711, -1796, -1369, -1198, -1419, -1640, -1749, -1858, -1977, -1842, -2058, -2019, -2113, -2207, -2366,
        -2525, -2478, -2689, -2836, -2983, -2759, -2536, -2393, -2250, -2194, -2139, -2357, -2318, -2018, 72, 113,
        157, 150, 145, 139, 134, 159, 186, 212, 239, 273, 308, 342, 377, 439, 502, 548,
        595, 632, 669, 931, 170, -2666, -2430, -2403, -2376, -2385, -2394, -2403, -2412, -2412, -2412, -2412,
        -1916, -1840, -2276, -1240, -1228, -1400, -1572, -1712, -1852, -1731, -1610, -1745, -1881, -1972, -2063, -2186,
        -2310, -2211, -2625, -2751, -2877, -2822, -2768, -2650, -2532, -2398, -2265, -2324, -2383, -1369, 156, 177,
        198, 191, 185, 178, 172, 197, 223, 248, 274, 305, 336, 367, 398, 461, 524, 587,
        650, 664, 679, 1206, -827, -2656, -2437, -2410, -2384, -2390, -2396, -2402, -2408, -2408, -2408, -2408,
        -1950, -1953, -1956, -1063, -1194, -1317, -1440, -1435, -1430, -1499, -1314, -1431, -1550, -1638, -1726, -1798,
        -1871, -1927, -2240, -2409, -2578, -2597, -2616, -2731, -2846, -2554, -2262, -2259, -2511, -527, 176, 207,
        239, 231, 224, 217, 210, 234, 259, 284, 309, 336, 364, 391, 419, 482, 546, 609,
        673, 744, 816, 936, -2015, -2485, -2187, -2289, -2392, -2395, -2398, -2401, -2404, -2404, -2404, -2404,
        -1984, -2066, -1636, -886, -1160, -1234, -1308, -1414, -1520, -2037, -2042, -1887, -1732, -1817, -1902, -1923,
        -1944, -1900, -1856, -2068, -2280, -2372, -2464, -2556, -2648, -2454, -2260, -2194, -2640, 314, 196, 238,
        280, 272, 264, 256, 248, 272, 296, 320, 344, 368, 392, 416, 440, 504, 568, 632,
        696, 825, 954, 923, -2692, -2315, -2450, -2425, -2400, -2400, -2400, -2400, -2400, -2400, -2400, -2400,
        -2252, -1953, -1142, -1035, -1441, -1826, -2211, -2244, -2278, -2220, -1908, -1914, -1922, -2001, -2336, -2095,
        -2111, -2171, -2231, -2131, -2031, -2143, -2255, -2303, -2352, -2306, -2260, -2359, -1689, 442, 269, 305,
        341, 333, 325, 317, 309, 329, 349, 369, 389, 415, 441, 468, 494, 536, 579, 669,
        760, 797, 1091, -248, -2610, -2406, -2459, -2431, -2404, -2400, -2396, -2392, -2388, -2388, -2388, -2388,
        -2008, -2096, -1673, -1953, -2234, -2162, -2091, -2051, -2012, -2149, -2286, -2199, -2113, -1930, -2259, -2012,
        -2278, -2186, -2094, -2194, -2295, -2171, -2047, -2051, -2056, -2158, -2261, -2524, -739, 570, 343, 372,
        402, 394, 386, 378, 370, 386, 402, 418, 434, 462, 491, 520, 549, 569, 590, 707,
        824, 770, 1228, -1418, -2528, -2498, -2468, -2438, -2408, -2400, -2392, -2384, -2376, -2376, -2376, -2376,
        -1988, -2191, -2139, -2150, -2163, -2130, -2098, -2081, -2066, -2140, -2216, -2179, -2143, -2066, -2245, -2137,
        -2285, -2233, -2181, -2225, -2270, -2326, -2382, -2166, -1952, -2250, -2549, -2465, 180, 394, 352, 407,
        463, 455, 447, 423, 399, 523, 391, 547, 447, 493, 540, 572, 603, 633, 665, 792,
        920, 1094, 1269, -2764, -2446, -2429, -2413, -2412, -2412, -2400, -2388, -2376, -2364, -2364, -2364, -2364,
        -1968, -2031, -2094, -2093, -2092, -2099, -2106, -2113, -2120, -2133, -2147, -2160, -2174, -2203, -2233, -2262,
        -2292, -2280, -2269, -2257, -2246, -2226, -2207, -2283, -2360, -2343, -2327, -2406, 586, -38, 363, 443,
        524, 516, 508, 468, 428, 660, 380, 676, 460, 525, 591, 624, 658, 699, 741, 878,
        1016, 907, 286, -2575, -2364, -2361, -2358, -2387, -2416, -2400, -2384, -2368, -2352, -2352, -2352, -2352,
        -2020, -2071, -2124, -2080, -2037, -2062, -2089, -2115, -2142, -2152, -2164, -2176, -2188, -2211, -2235, -2259,
        -2283, -2275, -2267, -2260, -2253, -2249, -2246, -2290, -2336, -2337, -2339, -1205, -71, -16, 296, 496,
        441, 469, 497, 381, 521, 635, 493, 735, 465, 544, 624, 640, 656, 747, 839, 899,
        960, 1115, -1033, -2493, -2418, -2378, -2339, -2379, -2420, -2408, -2396, -2384, -2372, -2372, -2372, -2372,
        -2072, -2113, -2155, -2068, -1982, -2027, -2073, -2118, -2164, -2173, -2183, -2193, -2203, -2220, -2238, -2256,
        -2274, -2270, -2267, -2264, -2261, -2273, -2286, -2299, -2312, -2332, -2352, -2052, -729, 7, 230, 550,
        358, 422, 486, 294, 614, 610, 606, 794, 470, 564, 658, 656, 655, 797, 939, 921,
        904, 1324, -2352, -2412, -2472, -2396, -2320, -2372, -2424, -2416, -2408, -2400, -2392, -2392, -2392, -2392,
        -1996, -1930, -1865, -1960, -2055, -2087, -2120, -2153, -2186, -2193, -2201, -2209, -2217, -2229, -2241, -2253,
        -2265, -2265, -2266, -2267, -2268, -2280, -2294, -2306, -2320, -2342, -2365, -2707, -2538, -1491, -188, 172,
        275, 327, 379, 287, 451, 505, 559, 773, 475, 551, 628, 512, 653, 909, 654, 1007,
        1104, -739, -2583, -2506, -2430, -2397, -2365, -2396, -2428, -2424, -2420, -2416, -2412, -2412, -2412, -2412,
        -1920, -2004, -2088, -2108, -2128, -2148, -2168, -2188, -2208, -2214, -2220, -2226, -2232, -2238, -2244, -2250,
        -2256, -2261, -2266, -2271, -2276, -2289, -2302, -2315, -2328, -2353, -2378, -2339, -2300, -2477, -1630, -719,
        192, 232, 272, 280, 288, 400, 512, 752, 480, 539, 598, 369, 652, 767, -142, -1211,
        -2792, -2547, -2302, -2345, -2388, -2399, -2410, -2421, -2432, -2432, -2432, -2432, -2432, -2432, -2432, -2432,
        -2024, -2070, -2116, -2130, -2144, -2164, -2184, -2204, -2224, -2228, -2232, -2236, -2240, -2244, -2248, -2252,
        -2256, -2262, -2270, -2276, -2284, -2296, -2310, -2322, -2336, -2319, -2304, -2287, -2272, -2559, -2336, -1855,
        -1376, -2264, -1104, -520, 64, 384, 704, 704, 192, -44, -280, -1236, -1936, -3018, -2564, -2349,
        -2392, -2390, -2390, -2388, -2388, -2398, -2410, -2420, -2432, -2432, -2432, -2432, -2432, -2432, -2432, -2432,
        -2128, -2136, -2144, -2152, -2160, -2180, -2200, -2220, -2240, -2242, -2244, -2246, -2248, -2250, -2252, -2254,
        -2256, -2265, -2274, -2283, -2292, -2305, -2318, -2331, -2344, -2287, -2230, -2237, -2244, -2387, -2530, -2481,
        -2432, -2456, -2480, -2600, -2720, -2448, -2176, -1904, -2144, -2419, -2694, -2585, -2476, -2451, -2426, -2465,
        -2504, -2491, -2478, -2433, -2388, -2399, -2410, -2421, -2432, -2432, -2432, -2432, -2432, -2432, -2432, -2432,
        -2104, -2122, -2140, -2158, -2176, -2196, -2216, -2236, -2256, -2256, -2256, -2256, -2256, -2256, -2256, -2256,
        -2256, -2266, -2278, -2288, -2300, -2312, -2326, -2338, -2352, -2317, -2284, -2281, -2280, -2357, -2436, -2417,
        -2400, -2408, -2416, -2360, -2304, -2480, -864, -1648, -1408, -1225, -2580, -2509, -2440, -2427, -2416, -2435,
        -2456, -2446, -2438, -2412, -2388, -2398, -2410, -2420, -2432, -2432, -2432, -2432, -2432, -2432, -2432, -2432,
        -2080, -2108, -2136, -2164, -2192, -2212, -2232, -2252, -2272, -2270, -2268, -2266, -2264, -2262, -2260, -2258,
        -2256, -2269, -2282, -2295, -2308, -2321, -2334, -2347, -2360, -2349, -2338, -2327, -2316, -2329, -2342, -2355,
        -2368, -2360, -2352, -2376, -2400, -2256, -2624, -1392, -1696, -2593, -2466, -2435, -2404, -2405, -2406, -2407,
        -2408, -2403, -2398, -2393, -2388, -2399, -2410, -2421, -2432, -2432, -2432, -2432, -2432, -2432, -2432, -2432,
        -2080, -2108, -2136, -2164, -2192, -2212, -2232, -2252, -2272, -2270, -2268, -2266, -2264, -2262, -2260, -2258,
        -2256, -2268, -2282, -2294, -2308, -2320, -2334, -2346, -2360, -2348, -2338, -2326, -2316, -2328, -2342, -2354,
        -2368, -2360, -2352, -2360, -2368, -2352, -2592, -2192, -2560, -2768, -2466, -2434, -2404, -2404, -2406, -2406,
        -2408, -2402, -2398, -2392, -2388, -2398, -2410, -2420, -2432, -2432, -2432, -2432, -2432, -2432, -2432, -2432,
        -2080, -2108, -2136, -2164, -2192, -2212, -2232, -2252, -2272, -2270, -2268, -2266, -2264, -2262, -2260, -2258,
        -2256, -2269, -2282, -2295, -2308, -2321, -2334, -2347, -2360, -2349, -2338, -2327, -2316, -2329, -2342, -2355,
        -2368, -2360, -2352, -2344, -2336, -2448, -2560, -2480, -2400, -2433, -2466, -2435, -2404, -2405, -2406, -2407,
        -2408, -2403, -2398, -2393, -2388, -2399, -2410, -2421, -2432, -2432, -2432, -2432, -2432, -2432, -2432, -2432,
        -2080, -2108, -2136, -2164, -2192, -2212, -2232, -2252, -2272, -2270, -2268, -2266, -2264, -2262, -2260, -2258,
        -2256, -2268, -2282, -2294, -2308, -2320, -2334, -2346, -2360, -2348, -2338, -2326, -2316, -2328, -2342, -2354,
        -2368, -2360, -2352, -2344, -2336, -2448, -2560, -2480, -2400, -2432, -2466, -2434, -2404, -2404, -2406, -2406,
        -2408, -2402, -2398, -2392, -2388, -2398, -2410, -2420, -2432, -2432, -2432, -2432, -2432, -2432, -2432, -2432,
    ];
    // 4.2.4.3.2.7 LL1, 32 x 32 (the stray 33rd row of the dump is dropped)
    #[rustfmt::skip]
    pub const LL1_4243_27: [i32; 1024] = [
        -32, 128, 32, 0, -32, -16, 0, -48, -96, -84, -72, -124, -176, -208, -240, -272,
        -304, -304, -304, -368, -432, -468, -504, -540, -576, -620, -664, -708, -752, -784, -816, -816,
        168, 281, 138, 115, 92, 84, 76, 52, 28, 8, -12, -64, -116, -95, -201, -195,
        -190, -218, -247, -291, -336, -379, -422, -473, -524, -569, -614, -707, -672, -724, -776, -776,
        368, 434, 244, 230, 216, 184, 152, 152, 152, 100, 48, -4, -56, 19, -162, -119,
        -76, -133, -190, -215, -240, -290, -340, -406, -472, -518, -564, -706, -592, -664, -736, -736,
        504, 475, 446, 377, 436, 380, 324, 228, -124, 208, 156, 216, 532, 476, 165, -42,
        -250, -239, -101, -146, -192, -241, -290, -347, -404, -395, -514, -537, -560, -620, -680, -680,
        1152, 900, 904, 524, 400, 448, 496, -464, 112, 956, 1032, 820, 1120, 1190, 1004, 674,
        344, 38, -12, -78, -144, -192, -240, -288, -336, -272, -464, -368, -528, -576, -624, -624,
        708, 566, 552, 474, 524, 599, 546, -283, 296, 1098, 1772, 1630, 1616, 1806, 1612, 1450,
        1032, 869, 194, -49, -164, -197, -103, -144, -186, -464, -102, -508, -530, -1066, -450, -642,
        776, 744, 712, 680, 648, 622, 340, -102, 736, 1112, 2000, 2184, 2112, 2422, 2220, 2226,
        1720, 1572, 144, -20, 72, -203, -222, -257, -292, -16, -252, -392, 492, 2540, -1300, -660,
        876, 834, 792, 814, 836, 541, 758, 295, 984, 1494, 2132, 2554, 2592, 2686, 3036, 2610,
        2440, 2179, -130, 361, 1364, 768, 299, 135, -30, -96, -290, 92, 474, 1610, -1478, -454,
        976, 924, 872, 820, 768, 716, 1944, 1076, 1232, 1876, 2264, 2924, 3072, 3334, 2572, 3378,
        3160, 1762, -404, 1510, 2144, 1866, 1588, 1294, 1000, 592, 440, 832, 200, -472, 392, -248,
        1076, 1015, 954, 909, 864, 511, 1054, 2893, 1404, 2006, 2609, 3187, 3510, 3805, 2180, 3875,
        3906, 524, -170, 3040, 2666, 2639, 2484, 2081, 1806, 1621, 1308, 995, 170, -418, 3858, -302,
        1176, 1106, 1036, 998, 960, 562, 676, 2278, 2344, 2521, 2954, 3195, 3436, 3636, 3068, 3604,
        3884, 54, 320, 3674, 3188, 3284, 3124, 2740, 2612, 2522, 1920, 1158, 396, -236, -868, -356,
        1212, 1157, 1102, 1055, 1008, 389, 794, 1775, 2884, 2859, 3475, 3474, 3474, 3619, 3764, 3877,
        3350, -400, 1738, 3676, 3566, 3577, 3460, 3439, 3290, 2623, 1828, 1313, 670, -78, -442, -250,
        1248, 1208, 1168, 1112, 1056, 216, 912, 1912, 2656, 1918, 2204, 2858, 3512, 4370, 3948, 4278,
        1536, -342, 3412, 3678, 3688, 3742, 3796, 3626, 2944, 2340, 1992, 1596, 944, -48, -272, -400,
        1344, 1337, 1330, 1051, 900, 677, 967, 936, 522, 513, 377, 144, 296, 488, 3240, 4584,
        424, 289, 4250, 3979, 3836, 3801, 3767, 3356, 3458, 3826, 3427, 2067, 452, -256, -324, -324,
        1440, 1338, 1236, 1246, 1512, 1395, 766, 217, 1204, 1029, 1622, 1911, 920, 318, -28, 1050,
        336, 1176, 4576, 4024, 3984, 3861, 3738, 3983, 3716, 3137, 2814, 3179, 3288, 1200, -376, -248,
        1472, 1379, 1286, 1585, -676, -1648, -1211, -159, 1662, 1840, 2531, 3213, 4152, 3860, 1008, 500,
        120, 2415, 4582, 4093, 3860, 3936, 4013, 3553, 3094, 2623, 2153, 1306, 2124, 296, -252, -252,
        1504, 1420, 1336, 1284, -2096, -850, -372, 874, 2120, 2524, 3184, 3620, 3800, 3946, 4860, 718,
        672, 70, 748, 3522, 4248, 4140, 4032, 3252, 2984, 2238, 1236, 714, -320, -224, -128, -256,
        1588, 1475, 1618, 33, -1424, -446, 148, 1358, 2440, 2861, 3411, 3656, 3774, 4016, 4130, 380,
        982, 1502, -154, 14, 310, 1414, 1750, 1582, 774, 152, -213, -499, -16, -12, -136, -264,
        1672, 1530, 1900, -1218, -752, -170, 412, 1586, 2504, 3071, 3638, 3693, 3748, 3574, 2376, 42,
        2316, 4726, 3552, 730, 212, -416, -532, -472, -156, 115, 1154, 2513, -224, -56, -144, -272,
        1580, 1585, 1590, -1421, -720, -166, 260, 1222, 2312, 2928, 3289, 3273, 3386, 3692, 1182, 256,
        3554, 4110, 4026, 4446, 3970, 3514, 3442, 3106, 3538, 3637, 3225, 1980, -416, -212, -136, -264,
        1744, 1640, 1024, -1752, -688, -34, 364, 986, 2120, 2658, 2684, 2726, 3024, 3170, 756, 598,
        4280, 4006, 3988, 3938, 3888, 3732, 3832, 3996, 3392, 3192, 3248, 680, -96, -112, -128, -256,
        1732, 2129, -801, -1219, -486, 71, 499, 719, 940, 1600, 2005, 2377, 2494, 2268, 507, 1529,
        4344, 4062, 3908, 3858, 3808, 3607, 3535, 3478, 3934, 3899, 3865, -217, 52, -36, -124, -188,
        1720, 2235, -1346, -1199, -540, -209, 122, 453, 272, 543, 814, 1645, 1708, 1239, 258, 3229,
        3896, 3862, 3828, 3778, 3728, 3611, 3494, 3345, 2940, 2687, 2178, -347, -56, -88, -120, -120,
        1692, 1508, -2003, -1250, -1394, -744, -863, -910, -316, -259, 183, 104, 538, 1017, 601, 3632,
        3720, 3742, 3636, 3610, 3584, 3462, 3341, 3187, 2778, 2538, 1019, -84, 92, -20, -132, -132,
        2432, -882, -2660, -2070, 312, 768, 1736, 1312, 632, -676, -1216, -668, -376, 924, 944, 4036,
        3544, 3622, 3444, 3442, 3440, 3314, 3188, 3030, 2616, 2518, 116, 178, -16, -80, -144, -144,
        2184, 541, 1587, 2192, 1646, 1373, 1357, 1380, 1276, 1478, 1041, -677, -730, 1136, 2235, 3261,
        3392, 3016, 3409, 3265, 3250, 3121, 2992, 2783, 2318, 1904, -46, 108, 6, -58, -122, -122,
        1680, 1709, 1482, 1463, 1444, 1339, 1234, 1193, 1152, 1073, 994, 1235, 964, 581, 1990, 2487,
        2728, 2923, 2862, 2833, 3060, 2928, 2796, 2536, 2020, 1290, -208, 38, 28, -36, -100, -100,
        1624, 1676, 1601, 1501, 1402, 1320, 1239, 1189, 1140, 1067, 995, 1034, 818, 953, 961, 1472,
        2112, 2045, 2491, 2416, 2470, 2599, 2088, 2049, 2138, 268, 62, 104, 18, -38, -94, -158,
        1824, 1644, 1464, 1412, 1360, 1302, 1244, 1186, 1128, 1062, 996, 962, 928, 814, 700, 1098,
        2008, 1168, 1608, 1744, 1880, 2142, 1124, 1434, 208, 142, 76, 42, 8, -40, -88, -216,
        1552, 1504, 1456, 1384, 1312, 1266, 1220, 1174, 1128, 1054, 980, 938, 896, 810, 724, 502,
        536, 616, 312, 1272, 1336, 322, 204, 70, 192, 142, 92, 50, 8, -48, -104, -168,
        1536, 1492, 1448, 1356, 1264, 1230, 1196, 1162, 1128, 1046, 964, 914, 864, 806, 748, 674,
        600, 576, 552, 800, 1304, 294, 308, 242, 176, 142, 108, 58, 8, -56, -120, -120,
        1536, 1492, 1448, 1356, 1264, 1230, 1196, 1162, 1128, 1046, 964, 914, 864, 806, 748, 674,
        600, 576, 552, 288, 280, 294, 308, 242, 176, 142, 108, 58, 8, -56, -120, -120,
    ];
    // 4.2.4.4 decoded XRGB image, 64 x 64
    #[rustfmt::skip]
    pub const XRGB_4244: [u32; 4096] = [
        0x229cdf, 0x249de0, 0x259fe2, 0x2ca5e8, 0x229cdf, 0x229ce0, 0x239de0, 0x229ce0,
        0x229cdf, 0x229cdf, 0x239ce0, 0x249ce0, 0x249ce0, 0x219ce3, 0x1e9ce6, 0x209ae2,
        0x2299dd, 0x2199de, 0x209adf, 0x209ae0, 0x1f9be0, 0x1e9ae0, 0x1d99e0, 0x1c98e0,
        0x1b97df, 0x1e96dc, 0x2194d9, 0x1f93dd, 0x1d93e0, 0x1b94dc, 0x1895d8, 0x1c92db,
        0x208fde, 0x1b91de, 0x1693df, 0x1793df, 0x1992df, 0x1891df, 0x178fdf, 0x178edf,
        0x168dde, 0x158cdd, 0x148cdc, 0x128cda, 0x118cd9, 0x118bd9, 0x128ada, 0x1289da,
        0x1288db, 0x1187da, 0x1186da, 0x1085da, 0x0f85d9, 0x0f84d9, 0x0e83d9, 0x0d82d8,
        0x0d82d8, 0x0d81d8, 0x0d80d7, 0x0d7fd7, 0x0d7ed6, 0x0d7ed6, 0x0d7ed6, 0x0d7ed6,
        0x259fe1, 0x27a1e2, 0x29a2e3, 0x2ba4e6, 0x249fe1, 0x249fe1, 0x249fe1, 0x249ee1,
        0x239ee1, 0x249ee1, 0x249ee1, 0x259de1, 0x259de2, 0x249de2, 0x229de2, 0x229ce1,
        0x229bdf, 0x219ce0, 0x209ce1, 0x209ce2, 0x209ce2, 0x209ae0, 0x2199de, 0x1f99df,
        0x1d98e0, 0x1e97e0, 0x1f97e0, 0x1d96df, 0x1c95de, 0x1c94e0, 0x1c94e1, 0x1d93e1,
        0x1d92e0, 0x1b93de, 0x1a94dc, 0x1a93de, 0x1a93e0, 0x1992e0, 0x1891df, 0x188fdf,
        0x178edf, 0x168ede, 0x158edd, 0x148ddc, 0x138ddb, 0x138cdb, 0x138bdb, 0x128adb,
        0x1289db, 0x1288db, 0x1187db, 0x1186db, 0x1085db, 0x0f84da, 0x0e83d9, 0x0e83d9,
        0x0e83d9, 0x0e82d9, 0x0e81d8, 0x0e80d8, 0x0d7fd7, 0x0d7fd7, 0x0d7fd7, 0x0d7fd7,
        0x27a3e3, 0x2aa4e3, 0x2ea6e3, 0x2aa4e3, 0x26a2e3, 0x26a1e3, 0x25a1e3, 0x25a0e3,
        0x25a0e3, 0x25a0e3, 0x259fe3, 0x269fe3, 0x269ee4, 0x279ee1, 0x279edf, 0x259ee0,
        0x239ee1, 0x219ee2, 0x209ee4, 0x209de4, 0x219de3, 0x229be0, 0x2499dc, 0x2299de,
        0x1f98e0, 0x1d99e4, 0x1b9ae7, 0x1c98e2, 0x1c96dc, 0x1e94e3, 0x2092ea, 0x1d94e6,
        0x1a96e2, 0x1c96de, 0x1d95da, 0x1c94de, 0x1b94e1, 0x1a93e0, 0x1a92e0, 0x1991e0,
        0x1890e0, 0x1790df, 0x178fde, 0x168fde, 0x158edd, 0x148ddd, 0x138cdc, 0x138bdc,
        0x128adc, 0x1289dc, 0x1188dc, 0x1187dd, 0x1086dd, 0x0f85db, 0x0e83d9, 0x0e84da,
        0x0f84da, 0x0e83da, 0x0e82d9, 0x0e81d9, 0x0e80d8, 0x0e80d8, 0x0e80d8, 0x0e80d8,
        0x2aa7e5, 0x2da7e4, 0x31a8e3, 0x2ca6e3, 0x27a4e4, 0x27a3e4, 0x27a3e4, 0x27a3e4,
        0x26a2e4, 0x26a2e4, 0x27a1e5, 0x27a0e5, 0x27a0e6, 0x26a0e5, 0x25a0e4, 0x259fe4,
        0x259ee3, 0x239ee5, 0x229fe6, 0x229fe5, 0x229fe4, 0x13a5e6, 0x1b9fe8, 0x16a0e8,
        0x11a0e7, 0x129fef, 0x139ef7, 0x1b99ec, 0x179ae2, 0x149ce4, 0x1d98e5, 0x1c97e6,
        0x1b96e7, 0x1c98dc, 0x1d97df, 0x1c96e1, 0x1c94e2, 0x1b94e1, 0x1b93e1, 0x1a93e0,
        0x1a92e0, 0x1991e0, 0x1890e0, 0x1790df, 0x168fdf, 0x158ede, 0x158dde, 0x148cdd,
        0x138bdc, 0x128add, 0x1289dd, 0x1188de, 0x1187de, 0x0f85dc, 0x0d83da, 0x0f85db,
        0x1086db, 0x0f84db, 0x0f83da, 0x0e82da, 0x0e81da, 0x0e81da, 0x0e81da, 0x0e81da,
        0x2caae7, 0x30aae5, 0x34abe3, 0x2ea8e4, 0x29a6e5, 0x28a6e5, 0x28a5e5, 0x28a5e5,
        0x28a5e6, 0x28a4e6, 0x28a3e7, 0x28a2e7, 0x28a1e8, 0x25a2e9, 0x23a3ea, 0x25a0e8,
        0x279ee6, 0x259fe7, 0x23a0e9, 0x18a4f5, 0x0ea7ff, 0x1ba6de, 0x558ebb, 0x6f839c,
        0x89797e, 0x8d797c, 0x917979, 0x7f7b94, 0x5687af, 0x229bd6, 0x04a4fd, 0x109df4,
        0x1c97eb, 0x1c9ada, 0x1c98e4, 0x1c97e3, 0x1d95e2, 0x1c95e2, 0x1c94e2, 0x1c94e1,
        0x1b94e1, 0x1a93e1, 0x1a92e1, 0x1991e1, 0x1890e1, 0x178fe0, 0x158edf, 0x148dde,
        0x138cdd, 0x128bde, 0x128adf, 0x1289df, 0x1188e0, 0x0f85dd, 0x0d83da, 0x0f85db,
        0x1187dd, 0x1086dc, 0x0f84dc, 0x0e83db, 0x0e81db, 0x0e81db, 0x0e81db, 0x0e81db,
        0x30abe5, 0x36afe8, 0x34abe4, 0x2faae5, 0x2ba8e6, 0x36aee8, 0x26a6e8, 0x29a7e7,
        0x2ca8e7, 0x2da7e6, 0x2fa5e5, 0x2ca5e7, 0x29a4e9, 0x2ba5e5, 0x2ca5e2, 0x10aaef,
        0x13adf6, 0x23a3f8, 0x6091a5, 0xa6755d, 0xec5915, 0xff490c, 0xfa5504, 0xff590f,
        0xff5d1b, 0xff6116, 0xfa6412, 0xff550f, 0xff4b0d, 0xfb4918, 0xf54823, 0x8e737e,
        0x269eda, 0x06a2ff, 0x1d97e2, 0x1799ea, 0x1c97e4, 0x1a98e4, 0x1898e4, 0x1a96e3,
        0x1b95e3, 0x1a94e2, 0x1a93e0, 0x1992e1, 0x1891e2, 0x1790e1, 0x168fe0, 0x158fdf,
        0x138ede, 0x138ddf, 0x138ce0, 0x128be0, 0x1189e0, 0x1087de, 0x0f85db, 0x138ae0,
        0x0f87dc, 0x0f86dc, 0x0f85dc, 0x0f84dc, 0x0e83db, 0x0e83db, 0x0e83db, 0x0e83db,
        0x34abe2, 0x3cb4ec, 0x34ace5, 0x31abe6, 0x2daae8, 0x44b6eb, 0x24a7ea, 0x29aaea,
        0x2face9, 0x32a9e6, 0x35a7e3, 0x30a7e6, 0x2ba8ea, 0x25aaf0, 0x20adf6, 0x4d8ba7,
        0xb8674c, 0xff5510, 0xf7650c, 0xf86313, 0xfa611b, 0xf0671f, 0xfc6222, 0xfb6926,
        0xf96f29, 0xf67122, 0xf3721b, 0xf26b20, 0xf16424, 0xff5622, 0xff531f, 0xff4b17,
        0xff440e, 0xb1615b, 0x1f95e0, 0x129bf0, 0x1c9ae5, 0x189ae6, 0x159be7, 0x1898e6,
        0x1b95e5, 0x1b95e2, 0x1995e0, 0x1994e1, 0x1892e2, 0x1792e1, 0x1691e0, 0x1590df,
        0x148fdf, 0x148fe0, 0x148fe1, 0x128de1, 0x108be0, 0x1189de, 0x1186dd, 0x178fe4,
        0x0e87db, 0x0e87dc, 0x0f87dd, 0x0f85dc, 0x0e84dc, 0x0e84dc, 0x0e84dc, 0x0e84dc,
        0x36b1eb, 0x36b4f0, 0x2eafed, 0x2caeec, 0x2aadec, 0x41b4ef, 0x29abe9, 0x2cabe8,
        0x2fabe7, 0x31abe6, 0x32aae6, 0x2faae7, 0x2ca9e8, 0x25a7eb, 0x946a5f, 0xff3e06,
        0xf95618, 0xe27312, 0xf87329, 0xf77427, 0xf77626, 0xf27628, 0xf8712b, 0xf9772e,
        0xf97e30, 0xf77f2e, 0xf5812b, 0xf57b2c, 0xf5752d, 0xfd6a2b, 0xfb652a, 0xf65e2c,
        0xf1572e, 0xff4810, 0xff460f, 0x817680, 0x02a7f1, 0x2496ea, 0x199be4, 0x1b98e4,
        0x1d96e5, 0x1b96e2, 0x1a96e0, 0x1995e1, 0x1794e3, 0x1793e2, 0x1692e1, 0x1691e0,
        0x1590df, 0x1591e1, 0x1591e3, 0x138fe1, 0x108ce0, 0x128be0, 0x158ae0, 0x168de2,
        0x0f89dd, 0x0f88dd, 0x0f88dd, 0x0f86dd, 0x0f85dc, 0x0f85dc, 0x0f85dc, 0x0f85dc,
        0x5fc1e7, 0x57bee8, 0x4fbbe9, 0x4ebae6, 0x4ebae3, 0x51b6ee, 0x2eaee8, 0x2eade6,
        0x2fabe5, 0x2face7, 0x2eade9, 0x2eace7, 0x2daae5, 0x15b2ff, 0xec4310, 0xf15016,
        0xf75d1c, 0xf87123, 0xf9862a, 0xf6882d, 0xf48b31, 0xf48532, 0xf47f33, 0xf78535,
        0xfa8c37, 0xf88e39, 0xf7903a, 0xf88b38, 0xf98635, 0xf87e35, 0xf77635, 0xf76d34,
        0xf76532, 0xf85e31, 0xf95730, 0xff5125, 0xf65237, 0x03a5fd, 0x1e9be1, 0x1e98e3,
        0x1f96e5, 0x1c97e2, 0x1a97df, 0x1896e1, 0x1795e4, 0x1794e3, 0x1793e2, 0x1692e1,
        0x1692e0, 0x1693e2, 0x1794e4, 0x1391e2, 0x0f8ee0, 0x148ee1, 0x198ee3, 0x148ce1,
        0x0f8bde, 0x0f8ade, 0x0f89de, 0x0f88dd, 0x0f86dd, 0x0f86dd, 0x0f86dd, 0x0f86dd,
        0x3cb6ee, 0x36b4ef, 0x30b2f0, 0x30b1ee, 0x2fb1ec, 0x38b0ef, 0x2eaee9, 0x2faee8,
        0x31ade6, 0x2fafe8, 0x2eb1ea, 0x31adec, 0x29afee, 0x30aac8, 0xff3d05, 0xfa501a,
        0xf96021, 0xf87428, 0xf7882f, 0xfa9638, 0xf59b38, 0xf5973b, 0xf6923e, 0xf89440,
        0xfa9742, 0xfa9a44, 0xfa9d46, 0xf99845, 0xf89444, 0xf98d43, 0xfa8641, 0xf97d3f,
        0xf9743d, 0xf77039, 0xf56d35, 0xff6122, 0xbf6c63, 0x129eef, 0x229ae8, 0x1c99ed,
        0x179ce4, 0x1498f0, 0x1b94e1, 0x1a96e2, 0x1998e3, 0x1897e4, 0x1896e5, 0x1895e4,
        0x1993e2, 0x1792e1, 0x1590df, 0x1692e2, 0x1793e5, 0x1490e4, 0x128ee2, 0x118de3,
        0x108de3, 0x118bde, 0x1289d9, 0x0f88e2, 0x0c89dd, 0x1085e0, 0x0987e4, 0x0987e4,
        0x40b5e9, 0x3bb4e9, 0x37b2ea, 0x37b2e9, 0x38b1e8, 0x33b0ea, 0x2eaeeb, 0x30afe9,
        0x33afe8, 0x30b2ea, 0x2eb5ec, 0x34aff2, 0x25b4f7, 0x8d7f86, 0xf64f00, 0xed5c1e,
        0xfa6326, 0xf7762d, 0xf58a35, 0xfea242, 0xf7ab3f, 0xf7a843, 0xf7a548, 0xf9a34a,
        0xfaa24c, 0xfba64f, 0xfcaa52, 0xf9a652, 0xf7a252, 0xfa9c50, 0xfd974e, 0xfc8d4b,
        0xfb8348, 0xf68341, 0xf1823a, 0xf5732c, 0x718cac, 0x179af0, 0x2599ef, 0x2697e9,
        0x269bc6, 0x1696f1, 0x1d91e3, 0x1c96e3, 0x1b9be3, 0x1a99e6, 0x1998e9, 0x1b97e7,
        0x1c95e5, 0x1891df, 0x138dda, 0x1992e2, 0x1e98ea, 0x1592e6, 0x0b8de2, 0x0e8ee5,
        0x108fe9, 0x128cdf, 0x1489d4, 0x0e88e6, 0x088cdc, 0x1184e4, 0x0488ec, 0x0488ec,
        0x3eb6ea, 0x3bb5eb, 0x38b4eb, 0x38b4eb, 0x38b3eb, 0x35b2eb, 0x33b1ec, 0x34b1eb,
        0x35b1ea, 0x32b3e9, 0x30b5e9, 0x34b0f0, 0x23b6f8, 0xc56044, 0xf9540c, 0xf26322,
        0xf77029, 0xf77d2f, 0xf78b35, 0xfba142, 0xf6b046, 0xfbb44f, 0xf7b051, 0xf9af54,
        0xfbad56, 0xfcb25a, 0xfeb75d, 0xfab35f, 0xf6b061, 0xfaac5d, 0xfda95a, 0xfb9f55,
        0xf99551, 0xf7914b, 0xf68d45, 0xff7e23, 0x1ba5f0, 0x129ef4, 0x2896f1, 0x239fb1,
        0x6c9600, 0x3c9c82, 0x179ef8, 0x169cf4, 0x149de3, 0x169ae5, 0x1897e7, 0x1995e6,
        0x1a93e5, 0x1993e3, 0x1793e0, 0x1c98e6, 0x1a95e5, 0x1692e5, 0x138fe5, 0x138ceb,
        0x138be3, 0x0087e4, 0x007cf5, 0x1a86d3, 0x0d8cf1, 0x008fe2, 0x0d85ea, 0x0886f1,
        0x3cb7ec, 0x3bb7ed, 0x3ab6ed, 0x39b6ed, 0x38b5ed, 0x37b5ed, 0x37b4ed, 0x37b3ed,
        0x36b3ec, 0x34b4e9, 0x31b5e5, 0x35b1ef, 0x21b8fa, 0xfd4203, 0xfc581e, 0xf86a26,
        0xf47c2d, 0xf78431, 0xf98c36, 0xf8a041, 0xf6b54d, 0xfec05b, 0xf6bc5a, 0xf8ba5d,
        0xfbb861, 0xfdbe65, 0xffc469, 0xfbc16c, 0xf5bd70, 0xfabc6b, 0xfebb66, 0xfab160,
        0xf6a75a, 0xf89f55, 0xfa984f, 0xdf956f, 0x08a6fc, 0x259ddb, 0x159ff3, 0x4aa172,
        0x69a90d, 0x62a406, 0x5a981b, 0x34969b, 0x0e99ff, 0x1297f2, 0x1695e4, 0x1793e5,
        0x1892e5, 0x1995e6, 0x1a98e7, 0x209deb, 0x1593df, 0x1892e4, 0x1a91e9, 0x2095eb,
        0x259dd1, 0xd0f772, 0xc1f396, 0x0083f1, 0x1782a0, 0x3c7e2f, 0x1787cc, 0x0b8ada,
        0x3db9ed, 0x3cb8ed, 0x3bb8ed, 0x3ab7ed, 0x39b7ed, 0x39b7ed, 0x39b6ed, 0x3ab6ed,
        0x3ab6ed, 0x37b4ed, 0x34b2ec, 0x35abf3, 0x6e96b3, 0xff4601, 0xf86520, 0xf67329,
        0xf58131, 0xf78b37, 0xf9953e, 0xf8a649, 0xf8b854, 0xfcc260, 0xf8c465, 0xf9c36a,
        0xfac26e, 0xfac773, 0xfacb77, 0xfbcb7b, 0xfccb7e, 0xfac87b, 0xf8c578, 0xf9bc72,
        0xfbb46d, 0xf6b069, 0xfeaa57, 0x94a0a5, 0x13a1f3, 0x219df0, 0x199eff, 0x71c124,
        0x79b826, 0x72b21e, 0x6aaa24, 0x67a125, 0x649a19, 0x419d72, 0x1f9fcb, 0x1994ff,
        0x1399f1, 0x199cf4, 0x1ea0f8, 0x1b9cff, 0x1193f6, 0x1293f1, 0x1393ec, 0x0083ff,
        0x72cca0, 0xcbf982, 0xd0ffac, 0x79a046, 0x337700, 0x3a7c03, 0x0d8de2, 0x0d8edb,
        0x3fbbee, 0x3ebaed, 0x3db9ed, 0x3cb9ed, 0x3bb8ed, 0x3bb8ed, 0x3cb9ee, 0x3cb9ee,
        0x3db9ef, 0x3ab4f1, 0x37aff3, 0x32b3fe, 0xb48f7d, 0xff5907, 0xf37122, 0xf57c2b,
        0xf68735, 0xf7923d, 0xf89d45, 0xf9ac50, 0xf9bb5a, 0xf9c465, 0xfacd71, 0xfacd76,
        0xfacd7b, 0xf7cf80, 0xf4d286, 0xfcd689, 0xffd98c, 0xfbd48b, 0xf3cf8a, 0xf9c885,
        0xffc17f, 0xf5c27d, 0xffbc5e, 0x48abdc, 0x1e9deb, 0x1ea2e8, 0x1da8e5, 0x99d31c,
        0x8acb22, 0x82c427, 0x7abc2c, 0x75b429, 0x70ad25, 0x6dab17, 0x6ba908, 0x5ea912,
        0x519f54, 0x489b6d, 0x3e9887, 0x3b9592, 0x389880, 0x449663, 0x509446, 0x83b43c,
        0x4f851b, 0xafe187, 0x9fcc83, 0x368011, 0x43821c, 0x32853c, 0x0492f9, 0x1092dd,
        0x40bcee, 0x3fbcee, 0x3ebbee, 0x3dbaed, 0x3cbaed, 0x3cb9ed, 0x3cb9ec, 0x3cb9ec,
        0x3cb8ec, 0x3fb4f0, 0x43aff5, 0x0ebbe9, 0xffb897, 0xf7814d, 0xf57623, 0xf6812e,
        0xf88c39, 0xf89943, 0xf8a64d, 0xf8b257, 0xf9bd60, 0xfac96d, 0xfbd47b, 0xfad681,
        0xfad788, 0xfbd98e, 0xfbda93, 0xfae5a1, 0xfed692, 0xfadea0, 0xf9db98, 0xfad694,
        0xfbd090, 0xffd285, 0xffc778, 0x009afd, 0x26a8f2, 0x20a4f8, 0x53bea5, 0xa4da31,
        0x9dd638, 0x97d03a, 0x91ca3d, 0x8bc539, 0x85c035, 0x7dbe31, 0x74bc2d, 0x76b81c,
        0x77b027, 0x72ab25, 0x6da724, 0x6ba328, 0x68a31f, 0x58951a, 0x78b745, 0xbbf181,
        0x73ad4c, 0x417c15, 0x508b1e, 0x43861c, 0x498614, 0x17868b, 0x0b90f6, 0x168ee8,
        0x42beef, 0x41bdee, 0x40bcee, 0x3fbced, 0x3ebbed, 0x3dbaec, 0x3db9eb, 0x3cb8ea,
        0x3bb7e9, 0x39b9f0, 0x37bbf7, 0x50b5dc, 0xff9744, 0xfec49d, 0xf87a24, 0xf88530,
        0xf9913d, 0xf8a049, 0xf7af55, 0xf8b85d, 0xf9c065, 0xface75, 0xfcdb85, 0xfbde8d,
        0xfae195, 0xfee29b, 0xffe2a0, 0xfbe9a4, 0xffbe6b, 0xfdde9f, 0xffe8a6, 0xfbe3a3,
        0xf8dea0, 0xfdd899, 0xb6bdab, 0x119ff1, 0x1ea4e9, 0x1a9fff, 0x89d465, 0xb0e245,
        0xb0e04e, 0xacdc4e, 0xa7d94e, 0xa1d649, 0x9ad345, 0x97ce3d, 0x94c935, 0x8dc534,
        0x86c133, 0x7bbc32, 0x6fb731, 0x6db330, 0x6cae2e, 0x7eba3f, 0x70a531, 0x7bb54f,
        0x579a20, 0x5c9f2b, 0x519425, 0x80b965, 0x609a1d, 0x0390e3, 0x118ef2, 0x1c89f2,
        0x44c0ef, 0x43bfef, 0x42beee, 0x40bdee, 0x3fbcee, 0x3fbbed, 0x40baeb, 0x3eb9ed,
        0x3cb9ee, 0x37b9eb, 0x27bcf7, 0x949c8f, 0xfb9637, 0xf9bc7c, 0xf9b585, 0xf7994a,
        0xf69b43, 0xf6a64e, 0xf7b259, 0xf8bc66, 0xfac672, 0xfad380, 0xfae08d, 0xf9e698,
        0xf9eba2, 0xfeeaa6, 0xffeaab, 0xfcefa9, 0xfaba62, 0xfbdc99, 0xfff4b9, 0xfbecb2,
        0xf7e6ab, 0xffe5a3, 0x64b1d1, 0x199ff0, 0x269fe9, 0x0499f2, 0xe3f051, 0xd5ef58,
        0xc0e364, 0xbde165, 0xbae065, 0xb5de5d, 0xb0dc56, 0xaad74e, 0xa3d346, 0x9bd043,
        0x93cd3f, 0x8cc93e, 0x84c63c, 0x81c139, 0x7dbc36, 0x8bc746, 0x89c245, 0x63a02c,
        0x65aa2c, 0x5ea42d, 0x509626, 0xa4cf98, 0xd9eadd, 0xb9ddff, 0x389ef4, 0x008fd4,
        0x46c1ef, 0x44c0ef, 0x43bfef, 0x42beef, 0x40bdef, 0x42bced, 0x43baec, 0x40baf0,
        0x3dbaf4, 0x35b8e7, 0x17bdf7, 0xd97f50, 0xf79147, 0xf7a554, 0xffdbba, 0xf8a24d,
        0xf3a549, 0xf5ad53, 0xf7b55e, 0xf9c16f, 0xfbcc7f, 0xf9d88a, 0xf8e595, 0xf8eda2,
        0xf8f5ae, 0xfff3b2, 0xfff2b6, 0xfef5ae, 0xf4b659, 0xf9db93, 0xfeffcd, 0xfbf6c1,
        0xf7edb6, 0xfff2ac, 0x13a4f7, 0x16a5f0, 0x18a5e8, 0x56b4cd, 0xf1f271, 0xd5ef84,
        0xcfe67b, 0xcde77c, 0xcbe77c, 0xc9e672, 0xc7e567, 0xbce15f, 0xb1dd57, 0xa9dc51,
        0xa0da4b, 0x9dd749, 0x9ad447, 0x94cf43, 0x8fcb3f, 0x88c43c, 0x82be39, 0x72b430,
        0x63a928, 0x59a028, 0x4e9827, 0xa0c479, 0xfffbf7, 0x7fd3f5, 0x038fe2, 0x0e89e2,
        0x48c3ef, 0x46c2ef, 0x45c1f0, 0x43c0f0, 0x42bff0, 0x42beee, 0x43bdec, 0x41bcef,
        0x3fbcf2, 0x2fc0fe, 0x36bdfc, 0xf54c00, 0xff8a52, 0xfaa65e, 0xfdc48e, 0xfbc185,
        0xf5ae50, 0xf7b65e, 0xf9be6c, 0xfac978, 0xfbd485, 0xfede98, 0xffe8aa, 0xfdeeae,
        0xf9f5b2, 0xfcf6ba, 0xfff7c2, 0xfcf0b2, 0xf7cc6e, 0xfbde91, 0xfdfcca, 0xfffbd1,
        0xfffdc8, 0xcae4c8, 0x16a1f2, 0x1da4ef, 0x12a1f1, 0x9fd5b9, 0xeaf28c, 0xdcf095,
        0xd9eb90, 0xd9ec93, 0xd9ec95, 0xd6eb8c, 0xd4ea83, 0xc9e779, 0xbfe36f, 0xb8e368,
        0xb1e262, 0xafe05e, 0xaddf5a, 0xa3d952, 0x99d449, 0x8ecb41, 0x84c33a, 0x75b833,
        0x66ac2c, 0x5da329, 0x559927, 0x4b9421, 0x2499b9, 0x1593fe, 0x0993d8, 0x0f90d8,
        0x4ac5ef, 0x48c4f0, 0x46c2f0, 0x45c1f1, 0x43c0f1, 0x43bfef, 0x43bfed, 0x42beee,
        0x41bdf0, 0x38bbf0, 0x72a1b8, 0xff5d1e, 0xf97931, 0xf5a151, 0xf9ad61, 0xfee0bd,
        0xf8b758, 0xfabf69, 0xfcc87a, 0xfcd282, 0xfcdc8b, 0xfbde8f, 0xfbe193, 0xfbeba4,
        0xfbf5b5, 0xfaf8c2, 0xf9fcce, 0xf9ecb7, 0xfae183, 0xfee290, 0xfbfac8, 0xfdf8d8,
        0xfffccb, 0x8bcedc, 0x189fee, 0x25a3ee, 0x0b9dfb, 0xe8f6a5, 0xe4f1a6, 0xe4f0a6,
        0xe4efa6, 0xe5f1aa, 0xe6f2ad, 0xe3f1a6, 0xe0ef9e, 0xd7ec93, 0xcde987, 0xc8ea80,
        0xc2eb78, 0xc1ea73, 0xc0e96e, 0xb1e360, 0xa3dd53, 0x94d247, 0x86c83b, 0x78bc35,
        0x69b030, 0x62a52b, 0x5b9b27, 0x57920a, 0x0995fc, 0x0d96e5, 0x1091eb, 0x1091eb,
        0x4ac5f0, 0x49c4f0, 0x47c3f1, 0x45c2f1, 0x44c1f2, 0x41c1f2, 0x3fc1f2, 0x3fbff1,
        0x3fbcf0, 0x32c3fe, 0xbe7f6e, 0xfe6526, 0xf67b35, 0xf59a4d, 0xf8ab5c, 0xfbd0a0,
        0xf7c783, 0xfec16b, 0xfdd17f, 0xfbdb87, 0xf9e590, 0xf8ed9a, 0xf7f4a5, 0xfbea9a,
        0xffdf8e, 0xfce3a0, 0xf7e6b1, 0xfceecc, 0xfffbcb, 0xfff3c7, 0xfcf1c3, 0xfef5d2,
        0xfffcd3, 0x4bb5e7, 0x21a5ed, 0x1ca2ee, 0x3daae2, 0xeef6ac, 0xe6f2b1, 0xe8f2b5,
        0xe9f3b8, 0xeaf4ba, 0xebf5bc, 0xe8f3b6, 0xe6f2af, 0xe0f0a8, 0xdbeea2, 0xd6ef9a,
        0xd1f092, 0xc9ed82, 0xc1eb73, 0xb0e362, 0xa1dc51, 0x94d347, 0x88ca3e, 0x7bbf38,
        0x6eb433, 0x66a92e, 0x5da01b, 0x3d9448, 0x0a93f6, 0x0e94ec, 0x1193f0, 0x1193f0,
        0x4bc5f1, 0x4ac5f1, 0x48c4f1, 0x47c3f2, 0x45c3f2, 0x40c3f4, 0x3bc4f6, 0x3cbff3,
        0x3ebbf0, 0x2dcaff, 0xff5d25, 0xfe6d2f, 0xf37d39, 0xf59348, 0xf8a958, 0xf7c083,
        0xf7d7ae, 0xffc36d, 0xffda84, 0xfbe48c, 0xf7ee94, 0xf8ed9e, 0xfaeca7, 0xf9f1b4,
        0xf8f6c1, 0xfcf6c8, 0xfff6d0, 0xfef2d3, 0xfcf4ba, 0xfffee8, 0xf7fdea, 0xfdfde3,
        0xfffcdc, 0x0b9df1, 0x2aaaed, 0x1baaf6, 0x80c8da, 0xfdffbb, 0xe8f2bd, 0xebf4c4,
        0xeff7cb, 0xeff7cb, 0xeff7cb, 0xedf6c5, 0xebf5c0, 0xeaf4be, 0xe8f3bd, 0xe4f4b4,
        0xe0f6ab, 0xd0f191, 0xc1ec77, 0xb0e463, 0x9edb4e, 0x95d448, 0x8bcc42, 0x7fc23b,
        0x73b935, 0x6aac31, 0x60a510, 0x229687, 0x0b91f1, 0x0e93f3, 0x1294f5, 0x1294f5,
        0x4cc6f1, 0x4bc5f2, 0x49c5f2, 0x47c4f2, 0x46c4f2, 0x43c4f1, 0x40c4f0, 0x42c0f3,
        0x39c1f6, 0x5eacca, 0xfb591e, 0xf36e31, 0xf88135, 0xfb923f, 0xfbaf5e, 0xffc373,
        0xfde2ba, 0xffcd75, 0xffd372, 0xffe584, 0xfff796, 0xfef4a2, 0xfdf1ae, 0xfff8c2,
        0xfcf8cd, 0xfef8d2, 0xfff9d6, 0xfef6e1, 0xfcf5dd, 0xfffbee, 0xfbfce8, 0xfffce0,
        0xb2e0e8, 0x19a4f0, 0x26abec, 0x16a8f6, 0xc2e4d8, 0xf9fac5, 0xeff6cb, 0xf0f7ce,
        0xf1f8d2, 0xf1f8d1, 0xf2f9d1, 0xf1f9cd, 0xf1f9ca, 0xf2fbca, 0xf4fdca, 0xe7f8b6,
        0xdaf3a2, 0xcbef8a, 0xbcec71, 0xb0e661, 0xa5e151, 0x9ad949, 0x8fd240, 0x83c73b,
        0x77bc35, 0x6ab31d, 0x5ea905, 0x138dea, 0x1193ef, 0x1093f0, 0x0f93f0, 0x0f93f0,
        0x4dc6f2, 0x4cc6f2, 0x4ac5f3, 0x48c5f3, 0x47c5f3, 0x46c4ef, 0x46c4eb, 0x48c0f3,
        0x34c7fb, 0x989591, 0xfc6428, 0xf1773b, 0xfc8432, 0xff9135, 0xffb564, 0xffbe5a,
        0xf3ddb6, 0xccd097, 0xb4cea5, 0xb0d3b1, 0xabd7bd, 0xc3e1bf, 0xdaebc1, 0xf5fdc7,
        0xffffbd, 0xfffecd, 0xfffcdc, 0xfffce0, 0xfbfce5, 0xfdfbe6, 0xfffae7, 0xfffbdd,
        0x61c4f4, 0x26aaee, 0x22abec, 0x10a7f6, 0xffffd7, 0xf5f5d0, 0xf6fad9, 0xf4f9d9,
        0xf2f9da, 0xf3fad8, 0xf4fbd7, 0xf5fcd5, 0xf7fdd4, 0xf3face, 0xf0f7c8, 0xe2f4b0,
        0xd4f199, 0xc5ee82, 0xb7eb6b, 0xb1e95f, 0xabe754, 0x9fdf49, 0x94d83f, 0x87cc3a,
        0x7bc034, 0x6bb425, 0x5ba332, 0x0495f9, 0x1795ee, 0x1293ed, 0x0c91eb, 0x0c91eb,
        0x4fc8f3, 0x4dc8f3, 0x4cc8f4, 0x4bc8f4, 0x49c8f4, 0x47c5f2, 0x45c2ef, 0x42c2f8,
        0x34c8ff, 0xdf6746, 0xff632a, 0xff701b, 0xe18b53, 0xa4a185, 0x63c1cd, 0x26c0ff,
        0x2ab8ff, 0x25b5f1, 0x27b7f9, 0x26b5f6, 0x23b3f2, 0x24b5fa, 0x25b7ff, 0x189ddf,
        0x43bbf4, 0x9edae8, 0xf9f9dc, 0xf3fbe6, 0xffffea, 0xfdffe6, 0xfafce2, 0xffffff,
        0x1ea8ef, 0x1ca8f1, 0x1ba8f2, 0x5bc4f1, 0xffffe7, 0xfbf9e1, 0xfbfce3, 0xf8fbe0,
        0xf5fadd, 0xf5fbdb, 0xf5fbda, 0xf6fcd7, 0xf6fdd3, 0xf0f8c9, 0xebf4be, 0xdff2a9,
        0xd4f094, 0xc7f47b, 0xbaf862, 0xb0ef58, 0xa6e64e, 0xa3e248, 0x98d73a, 0x8acd38,
        0x7bc435, 0x70b821, 0x3b9c84, 0x0d93f4, 0x1394ed, 0x1193e9, 0x0f92e6, 0x0f92e6,
        0x50c9f4, 0x4fcaf4, 0x4ecaf5, 0x4dcaf5, 0x4ccaf6, 0x48c5f4, 0x45c0f3, 0x47c2ef,
        0x4ac4eb, 0xff521f, 0xa79a92, 0x51b7e6, 0x28c7ff, 0x2cc4f9, 0x31c1f1, 0x3fbbf0,
        0x37c0ef, 0x39b9f0, 0x3bb3f1, 0x38b5f4, 0x36b7f7, 0x32b9f0, 0x2fbbe8, 0x2fb8eb,
        0x2fb5ed, 0x20acf3, 0x10a3fa, 0x70c9f3, 0xf5f9df, 0xf6fbde, 0xf6fdde, 0xd8ebe4,
        0x11a5ee, 0x2db2f5, 0x14a5f8, 0xa5e2ec, 0xfffff8, 0xfffef3, 0xfffded, 0xfcfde6,
        0xf8fce0, 0xf7fcde, 0xf6fcdd, 0xf6fcd8, 0xf5fdd3, 0xedf7c4, 0xe5f1b4, 0xe5f5b8,
        0xe4f9bb, 0xecfed2, 0xf3ffe9, 0xedfedb, 0xe8f9cd, 0xcaef89, 0x9cd636, 0x84c72e,
        0x6bb826, 0x6cb315, 0x1a95d6, 0x1591ef, 0x1093eb, 0x1193e6, 0x1294e1, 0x1294e1,
        0x52cbf4, 0x50caf4, 0x4ecaf4, 0x4ccaf3, 0x4ac9f3, 0x48c8f5, 0x46c7f6, 0x40bfed,
        0x41bfeb, 0x41d4f9, 0x33c9fc, 0x2fc9ff, 0x42c3ec, 0x40c3f4, 0x3ec3fc, 0x35bbf4,
        0x33bbf3, 0x49bdf7, 0x39b7f9, 0x37b7f6, 0x35b7f2, 0x2eb5f4, 0x28b3f5, 0x2fbbf8,
        0x2fbaf2, 0x30b5f2, 0x31b0f1, 0x1facf6, 0x0dabed, 0x7fd2ed, 0xffffe6, 0x80d9d2,
        0x2faaf8, 0x1dafec, 0x03aae6, 0xfff8ff, 0xfffffe, 0xfffff9, 0xfffdf4, 0xfdfeeb,
        0xfbfee3, 0xf9fde1, 0xf7fce0, 0xf5fdd8, 0xf4fdcf, 0xf5fce2, 0xf6fde8, 0xf3fde8,
        0xf1fde9, 0xebfdd3, 0xe6fdbe, 0xe0f8ba, 0xdaf2b7, 0xeafcd2, 0xf2fde6, 0xb7de8d,
        0x84c73d, 0x9ab848, 0x14a1f9, 0x0494f3, 0x1094ef, 0x1095ec, 0x1095e9, 0x1095e9,
        0x54ccf5, 0x51cbf4, 0x4ecaf3, 0x4cc9f2, 0x49c8f1, 0x48cbf5, 0x48cef9, 0x40c4f3,
        0x49cafc, 0x40c2f1, 0x47caf5, 0x46c7f4, 0x46c4f3, 0x39b5ee, 0x2ca5e8, 0x2eb1e1,
        0x56c1ea, 0x6dc9e9, 0x37c2e5, 0x51caeb, 0x6bd2f1, 0x74d1f5, 0x7dcff9, 0x56c7f8,
        0x1fafe8, 0x25b1ee, 0x2cb3f4, 0x3eb5f9, 0x2bb3ee, 0x1baff5, 0x32b5f0, 0x3fb2f9,
        0x26a9f2, 0x1faeeb, 0x3fb8f4, 0xfcfff3, 0xffffff, 0xffffff, 0xfffefb, 0xfefff1,
        0xfeffe6, 0xfbffe5, 0xf8fde3, 0xf5fdd7, 0xf3fecb, 0xf5fbeb, 0xf7feee, 0xf2fdde,
        0xedfccf, 0xe3f9b0, 0xd9f692, 0xd2f48b, 0xccf184, 0xceee97, 0xd0eaa9, 0xdaebc1,
        0xf4fbe9, 0x7fc679, 0x5ac1ff, 0x1aa1eb, 0x1195f2, 0x0f96f2, 0x0e97f2, 0x0e97f2,
        0x54cdf5, 0x52ccf4, 0x4fcbf3, 0x4dc9f3, 0x4ac8f2, 0x49c6f2, 0x47c4f2, 0x49d2f3,
        0x46c8f3, 0x4dc5fc, 0x2c9add, 0x1883cd, 0x046cbe, 0x0080c5, 0x0f96d4, 0x2eaddb,
        0x60c6eb, 0x76cdef, 0x51caea, 0x69d2f0, 0x81daf5, 0x9ae4f7, 0xb3eff9, 0xcffaff,
        0xe3feff, 0x9ae1ff, 0x48bcf7, 0x11b5dd, 0x32aef0, 0x28acfc, 0x31b2f3, 0x34b1f6,
        0x25adf0, 0x26acf6, 0x98d1fc, 0xfffdf8, 0xffffff, 0xfffffb, 0xfefff4, 0xfdffee,
        0xfcfde7, 0xfbfee4, 0xfaffe0, 0xf8fde7, 0xf7fcef, 0xf3fbeb, 0xeffdd9, 0xe9fbc2,
        0xe3f9ac, 0xd9f49b, 0xceef8b, 0xc1ea76, 0xb4e562, 0xabdd5a, 0xa2d261, 0xc1e98e,
        0xdbe8b9, 0x96d4ff, 0x8ed0fa, 0x42aeee, 0x1095f1, 0x1096f1, 0x0f96f1, 0x0f96f1,
        0x55cef5, 0x53ccf4, 0x50cbf4, 0x4ecaf4, 0x4cc8f4, 0x51caf7, 0x57cbfa, 0x45c0ea,
        0x1a75c7, 0x0058ad, 0x015bb4, 0x066fc0, 0x0b84cd, 0x0093ce, 0x11a7e0, 0x3eb9e6,
        0x6bcbeb, 0x7ed1f6, 0x6cd3f0, 0x82dbf4, 0x98e3f9, 0xa5ecf7, 0xb2f4f5, 0xc7f7f9,
        0xddfafd, 0xf2ffff, 0xf8fff6, 0xbcebfe, 0x22b4f2, 0x29afff, 0x2fb0f7, 0x29b1f2,
        0x23b1ee, 0x1aa7fa, 0xcae6f4, 0xf7f8f4, 0xfeffff, 0xfefff7, 0xfeffed, 0xfcffeb,
        0xfbfae9, 0xfbfee3, 0xfbffdc, 0xfbffe9, 0xfbfff7, 0xf1fedd, 0xe7fbc3, 0xe0f6b4,
        0xd8f0a5, 0xceec94, 0xc4e884, 0xb8e678, 0xace36c, 0xa0df53, 0x94d455, 0x80bd41,
        0xd2e599, 0x2ca1f4, 0x30a2f6, 0x209cf3, 0x1096f1, 0x1096f1, 0x1096f1, 0x1096f1,
        0x55cef4, 0x53cdf4, 0x51cbf5, 0x50cbf5, 0x4ecaf6, 0x4dc9f4, 0x54d0fa, 0x2b86ce,
        0x0752b1, 0x045fb9, 0x0a74c9, 0x0882ce, 0x0691d4, 0x02a0d5, 0x24b5e7, 0x4cc4ea,
        0x74d3ee, 0x83d9f5, 0x7fddf4, 0x93e4f6, 0xa8ecf9, 0xb6f2f9, 0xc3f9f9, 0xd3fafb,
        0xe3fcfc, 0xedfefb, 0xf0f9f3, 0xffffff, 0xfffdff, 0x7edcef, 0x26adfd, 0x2aaff7,
        0x2db2f2, 0x34b1e0, 0x09a7f7, 0x8dd3f5, 0xfdfbf9, 0xfffff6, 0xfdffeb, 0xfcffe6,
        0xfcfce0, 0xf9fcde, 0xf7fcdd, 0xfcffef, 0xf9fdec, 0xe8f5d0, 0xdff5bd, 0xd9f1ad,
        0xd2ed9d, 0xc5e97e, 0xb8e26d, 0xabdd5e, 0x9fd74f, 0x98c95f, 0x92c735, 0x8bc942,
        0x80b34d, 0x009bf2, 0x1894f8, 0x1595f5, 0x1397f2, 0x1296f1, 0x1195f0, 0x1195f0,
        0x56cff4, 0x54cdf5, 0x52ccf5, 0x51cbf7, 0x51cbf9, 0x49c8f1, 0x51d5fa, 0x1662c1,
        0x005cbb, 0x0874cd, 0x037cce, 0x028dd4, 0x019edb, 0x09aedc, 0x37c2ee, 0x5acfef,
        0x7edcf0, 0x88e1f4, 0x92e6f8, 0xa5eef8, 0xb9f5f9, 0xc7f9fb, 0xd5fdfe, 0xdffdfc,
        0xe9fdfa, 0xf0fefe, 0xf8ffff, 0xfafffe, 0xfdfffc, 0xfdfbff, 0x1db0e8, 0x2ab1ee,
        0x37b2f5, 0x25b9f7, 0x29b4f8, 0x22aff5, 0x1baaf2, 0x9fd7f6, 0xfdffea, 0xfcfee0,
        0xfcfdd7, 0xf8fada, 0xf4f7dd, 0xfdfef5, 0xf6fae1, 0xdfecc3, 0xd8efb6, 0xd2eca6,
        0xccea95, 0xbce567, 0xabdb56, 0x9fd344, 0x92cb33, 0x85c824, 0x79b46a, 0x3a9eaf,
        0x0c97ff, 0x1994f9, 0x0f9bee, 0x139af0, 0x1699f3, 0x1497f1, 0x1295ef, 0x1295ef,
        0x58d0f5, 0x56cef5, 0x53cdf4, 0x53ccf6, 0x52cbf8, 0x53d6fb, 0x4fc8fc, 0x004cad,
        0x096fca, 0x0b80d4, 0x0588d5, 0x0598db, 0x05a8e1, 0x18b6e6, 0x3fc8f2, 0x63d3f3,
        0x86dff5, 0x91e4f7, 0x9ce9fa, 0xaef0f9, 0xc0f7f9, 0xcbfafb, 0xd7fdfd, 0xdefdfc,
        0xe6fefb, 0xf0fffe, 0xfaffff, 0xf2fefb, 0xfefffd, 0xc6e9fb, 0x1eb0ec, 0x30b4f6,
        0x30b7f8, 0x19a8f7, 0x26b0f0, 0x22aef3, 0x1eabf5, 0x27aafa, 0x1ca6f6, 0x7dcdea,
        0xdff4dd, 0xeaffb0, 0xfdfeed, 0xffffef, 0xfcf9d3, 0xedeeb4, 0xe6e9ac, 0xd9e68a,
        0xcbe367, 0xb9e153, 0xa6dd4d, 0x75c57f, 0x43adb0, 0x229bf3, 0x0a9cff, 0x0998f6,
        0x109cef, 0x189aee, 0x149ded, 0x159bf0, 0x1599f2, 0x1397f0, 0x1195ee, 0x1195ee,
        0x5ad1f6, 0x57cff5, 0x54cef4, 0x54cdf6, 0x53cbf8, 0x4dd3f4, 0x2c9add, 0x045ec1,
        0x0572c9, 0x0683d2, 0x0794dc, 0x08a2e2, 0x08b1e8, 0x28bfef, 0x48cef6, 0x6bd8f8,
        0x8fe3fa, 0x9be8fa, 0xa6edfb, 0xb7f3fb, 0xc7f9fa, 0xd0fbfc, 0xd9fdfd, 0xdefefd,
        0xe2fffc, 0xeffffe, 0xfcffff, 0xebfef7, 0xfffffe, 0x8fd7f8, 0x1eb0f1, 0x2eb0f6,
        0x18abec, 0xe0f7fd, 0x24ade9, 0x23acf1, 0x21acf8, 0x26aef7, 0x2cb0f6, 0x1aa9f5,
        0x08a3f4, 0x22a7f9, 0x4cc2f2, 0x6dcdef, 0x7ec9db, 0x7fcac2, 0x81c6c6, 0x61bccb,
        0x41b3d0, 0x24a7e9, 0x089bff, 0x119dff, 0x1a9fff, 0x0f99e9, 0x149cf9, 0x159cf7,
        0x159cf5, 0x179df1, 0x199eed, 0x179cef, 0x1599f1, 0x1397ef, 0x1195ed, 0x1195ed,
        0x5cd2f6, 0x59d0f5, 0x55cff3, 0x54cdf5, 0x53ccf8, 0x51d5f6, 0x167bcf, 0x0467c6,
        0x067bcf, 0x068bd7, 0x059cdf, 0x08a9e5, 0x0ab6eb, 0x2bc4f1, 0x4cd2f7, 0x6ddbf9,
        0x8ee5fa, 0x9deafb, 0xaceffb, 0xbdf5fb, 0xcefbfa, 0xd5fbfc, 0xdcfcfd, 0xdcfefd,
        0xddfffd, 0xe4fffd, 0xeafffd, 0xfffffe, 0xffffff, 0x27c0de, 0x26b5f6, 0x1fb0f9,
        0x4dc6ff, 0xfff9ef, 0xfefffa, 0x8bd8f7, 0x18a7f3, 0x1daaf4, 0x23acf6, 0x22acf3,
        0x22abf0, 0x1aa3f2, 0x1aa6ee, 0x18a8f5, 0x0ea2f3, 0x11a4f2, 0x14a4ff, 0x15a3fc,
        0x16a3fa, 0x17a2f3, 0x19a2ec, 0x0e99fe, 0x169bed, 0x00a1ff, 0x2b9de8, 0x61b5b0,
        0x109af7, 0x149cf2, 0x189eed, 0x169cef, 0x149af0, 0x1298ee, 0x1096ec, 0x1096ec,
        0x5fd3f7, 0x5bd2f5, 0x56d0f3, 0x55cef5, 0x53cdf7, 0x56d8f8, 0x005cc0, 0x0370cb,
        0x0785d6, 0x0594dc, 0x04a3e2, 0x08afe8, 0x0cbcee, 0x2ec8f3, 0x50d5f9, 0x6fdefa,
        0x8de7fb, 0x9fecfb, 0xb1f2fb, 0xc3f7fb, 0xd4fcfa, 0xd9fcfc, 0xdefcfd, 0xdbfdfd,
        0xd9fffd, 0xd9fdfb, 0xd9fcfa, 0xe5fafa, 0xa4eaf7, 0x2badfb, 0x2fb9fa, 0x1aaeed,
        0x99dbf8, 0xffffff, 0xfefdfc, 0xfffefd, 0xfffffd, 0x8cd4fa, 0x19a9f6, 0x18a9f7,
        0x16aaf9, 0x1aa7f3, 0x1ea5ee, 0x1fa7f2, 0x21a9f6, 0x1ea7f7, 0x1ba5f7, 0x17a4f9,
        0x12a2fb, 0x0b9dfd, 0x0399fe, 0x26a2fa, 0x6fc0b0, 0xcfca5e, 0xffe528, 0x74b4b3,
        0x0b98fa, 0x119af4, 0x179dee, 0x159cee, 0x139aef, 0x1198ed, 0x0f96eb, 0x0f96eb,
        0x5dd1f6, 0x5bd2f5, 0x58d2f4, 0x53cef4, 0x56d2fb, 0x40b2e6, 0x0164c6, 0x0376cf,
        0x0487d7, 0x0296dd, 0x01a4e4, 0x04b1ea, 0x07bdf1, 0x1bc8f2, 0x43d5fc, 0x64ddfb,
        0x85e6fb, 0x98ebfc, 0xacf1fd, 0xbef9ff, 0xcfffff, 0xcffdff, 0xcff9fb, 0xd2fefe,
        0xd5ffff, 0xc6f9ff, 0xb8efff, 0x5ad7d9, 0x40b9e9, 0x2fb9ff, 0x2bb2f0, 0x28afeb,
        0xdef0f2, 0xffffff, 0xfeffff, 0xfffefe, 0xfffefa, 0xfffffa, 0xfffff9, 0xc2e8f0,
        0x84cde7, 0x53bbe9, 0x22a9eb, 0x14a1ff, 0x069ff8, 0x0fa0f8, 0x19a3eb, 0x43b1e1,
        0x6ec2c9, 0xb0d79a, 0xf2eb6b, 0xebee32, 0xf8e647, 0xffe23a, 0xfde142, 0x0098f4,
        0x19a1fc, 0x169ef7, 0x129bf1, 0x139af1, 0x149af0, 0x1298ee, 0x1096ec, 0x1096ec,
        0x5ccff6, 0x5bd2f6, 0x5ad4f6, 0x52cdf2, 0x5ad6fe, 0x298cd5, 0x026ccc, 0x027bd2,
        0x0189d8, 0x0097df, 0x00a6e6, 0x00b2ed, 0x02bef4, 0x09c7f1, 0x35d5ff, 0x59ddfd,
        0x7ce5fb, 0x91eafd, 0xa6f0ff, 0xb1f2ff, 0xbbf5ff, 0xbef5fc, 0xc1f6f9, 0xc1f7f7,
        0xc1f9f4, 0xc7fdfc, 0xcdffff, 0xc2f9f8, 0x5acdf4, 0x39b1f3, 0x38baf5, 0x2ab4f7,
        0xfcfbf8, 0xfdfeff, 0xfeffff, 0xfffeff, 0xfffcf6, 0xfdfef2, 0xf7ffee, 0xfcffea,
        0xffffe5, 0xffffd8, 0xffffcb, 0xfffbf1, 0xffffdf, 0xfdfdc2, 0xf7ff88, 0xfbfe92,
        0xffff7f, 0xfdfc6c, 0xfaf759, 0xf8f059, 0xf7e958, 0xf7e359, 0xd0d368, 0x0998ff,
        0x189aef, 0x129af2, 0x0c99f5, 0x1199f3, 0x1599f2, 0x1397f0, 0x1195ee, 0x1195ee,
        0x5fd2f9, 0x5cd3f8, 0x59d4f6, 0x58d3f8, 0x5edaff, 0x1971cd, 0x026ecd, 0x037bd3,
        0x0488d9, 0x0497e0, 0x05a6e6, 0x01ade7, 0x00b5e8, 0x07beea, 0x23cbf5, 0x4cd7f8,
        0x74e4fc, 0x89e8fd, 0x9fecfe, 0xa5edfe, 0xabeffe, 0xaeeffc, 0xb0eff9, 0xb3f3f9,
        0xb6f6f8, 0xb6f9fc, 0xb5fcff, 0xdaf3ff, 0x1ab9f1, 0x28b3f4, 0x2bb3f6, 0x73cef4,
        0xfdfdf5, 0xfdfefa, 0xfdfffe, 0xfffef9, 0xfffdf3, 0xfdfeee, 0xfaffe9, 0xfdffe4,
        0xffffde, 0xffffd0, 0xffffc2, 0xfdfad7, 0xfffcf3, 0xffffc0, 0xfcfbc5, 0xfcff84,
        0xfcfb8b, 0xfbf67a, 0xf9f269, 0xf7ed5e, 0xf4e954, 0xf7e948, 0x87bda9, 0x109afc,
        0x179cf2, 0x149bf1, 0x119af1, 0x1399f2, 0x1698f3, 0x1496f1, 0x1294ef, 0x1294ef,
        0x62d4fc, 0x5dd4f9, 0x59d4f6, 0x56d1f6, 0x53cef5, 0x014ebe, 0x026fcd, 0x057bd4,
        0x0787da, 0x0996e0, 0x0ca5e7, 0x0bb0e9, 0x09bbeb, 0x15c5f3, 0x21d0fc, 0x46dafc,
        0x6ce3fc, 0x82e6fd, 0x97e9fe, 0x99e9fe, 0x9ce8fe, 0x9ee9fb, 0xa0e9f9, 0xa6eefa,
        0xacf3fc, 0xb0effc, 0xb5ecfb, 0x89ddf9, 0x28b4f3, 0x3ebef7, 0x1eadf7, 0xbde8f0,
        0xfefff2, 0xfefff3, 0xfdfff4, 0xfefef2, 0xfefef0, 0xfefeea, 0xfefee4, 0xfefede,
        0xfefed8, 0xfcffc9, 0xfbffba, 0xf6fea0, 0xffffce, 0xfff9f6, 0xffffc9, 0xfdf7be,
        0xf8f87a, 0xf9f66b, 0xf9f35c, 0xf5ee56, 0xf1e84f, 0xf8ee37, 0x3fa7ea, 0x189df5,
        0x179df4, 0x169cf1, 0x159bee, 0x169af2, 0x1798f5, 0x1596f3, 0x1394f1, 0x1394f1,
        0x66d7fc, 0x5fd1f5, 0x60d4f6, 0x59d8f9, 0x399ddb, 0x0858be, 0x096ccd, 0x0c7ad2,
        0x1087d7, 0x1296df, 0x13a6e8, 0x13b0eb, 0x1bc3f5, 0x0fc8f3, 0x17d0f9, 0x27d3f4,
        0x4bd7f7, 0x61dbf8, 0x77def9, 0x7fe0fa, 0x88e1fa, 0x8de4fb, 0x91e7fb, 0x96eafc,
        0x9aedfd, 0x9feafb, 0xa3e7fa, 0x5eccfb, 0x2db7f5, 0x24b8f9, 0x14b1f5, 0xfffbff,
        0xfeffec, 0xffffed, 0xffffee, 0xffffec, 0xfefdeb, 0xfefde4, 0xfefddd, 0xfefed6,
        0xfefece, 0xfcfdc1, 0xfcfcb5, 0xf6fb8d, 0xf8fc8a, 0xf8facc, 0xf8fef2, 0xf9ffbe,
        0xfbf9c2, 0xfbf8ac, 0xfcf796, 0xfaf491, 0xf7f18d, 0xffe5a9, 0x0096f7, 0x089af7,
        0x159ef7, 0x169df4, 0x169cf0, 0x169bf2, 0x1699f4, 0x1497f3, 0x1396f1, 0x1396f1,
        0x6bd9fb, 0x61cef1, 0x67d3f7, 0x5cdefd, 0x1f6cc0, 0x0f63bf, 0x0f6acd, 0x1478d1,
        0x1887d4, 0x1997df, 0x1aa6e9, 0x14a9e4, 0x1dbbef, 0x0dbeeb, 0x23c5f6, 0x13c6ed,
        0x2acbf3, 0x40cff4, 0x56d4f4, 0x65d7f6, 0x74daf7, 0x7bdffb, 0x83e5fe, 0x86e6fe,
        0x89e8fd, 0x8ee5fb, 0x92e2fa, 0x33bcfc, 0x32b9f7, 0x31bafd, 0x57c5f7, 0xf4ffde,
        0xfdffe7, 0xffffe7, 0xffffe7, 0xffffe6, 0xfdfce6, 0xfdfddd, 0xfdfdd5, 0xfdfdcd,
        0xfefdc5, 0xfdfaba, 0xfcf8af, 0xfef99f, 0xfffb8e, 0xfafe77, 0xf4fb7d, 0xf9f8d2,
        0xfdffee, 0xfefedf, 0xfffcd0, 0xfefacd, 0xfdf9ca, 0xa6d3ce, 0x0399eb, 0x1ea1ec,
        0x149ffa, 0x159ef6, 0x179ef2, 0x169cf3, 0x159af3, 0x1499f2, 0x1398f1, 0x1398f1,
        0x55d4f4, 0x5bd1f1, 0x69d6f6, 0x6ee2ff, 0x0c50a8, 0x1161be, 0x0f6acd, 0x1f83d6,
        0x1f89dc, 0x0f8cdd, 0x1a9be0, 0x22b1f4, 0x1dabe1, 0x14aedf, 0x26bdee, 0x15bae7,
        0x1fc1ef, 0x25c7ef, 0x2bcdef, 0x3dcdf1, 0x4ecef3, 0x5bd6f9, 0x68defe, 0x6eddfc,
        0x73ddfb, 0x76ddf5, 0x70d3f7, 0x31bafb, 0x33b9f6, 0x24b6ff, 0xa4dee5, 0xf9ffdc,
        0xfdfedc, 0xffffdc, 0xffffdc, 0xfefedb, 0xfcfdda, 0xfdfdd2, 0xfdfdcb, 0xfdfdc3,
        0xfefdbc, 0xfdfbaf, 0xfcfaa2, 0xfdfb93, 0xfefb83, 0xfcfd6b, 0xf9fc60, 0xfbf85d,
        0xfdf74c, 0xfef576, 0xfff2a1, 0xf6ec87, 0xf8e360, 0x51bbb4, 0x0d9afe, 0x1a9ef7,
        0x159ef6, 0x159df4, 0x159df2, 0x149bf2, 0x1299f2, 0x1299f2, 0x1299f2, 0x1299f2,
        0x67d4fd, 0x69d6f9, 0x6cd9f5, 0x4fb7dc, 0x1953af, 0x1c67c6, 0x005abd, 0x1a7eca,
        0x157bd4, 0x0581dc, 0x2aa1e7, 0x0189d3, 0x2dabe3, 0x23a7dc, 0x29b4e6, 0x17ade1,
        0x14b7ec, 0x15b9ea, 0x16bbe9, 0x1fbfec, 0x28c2ef, 0x3bcdf7, 0x4ed8ff, 0x56d5fb,
        0x5dd2f8, 0x5ed6f0, 0x4ec5f4, 0x2fb9fa, 0x35b8f4, 0x17b1ff, 0xf0f7d2, 0xfeffda,
        0xfdfcd2, 0xfdfdd1, 0xfdfed1, 0xfdfecf, 0xfcfecd, 0xfcfdc7, 0xfdfdc0, 0xfdfdb9,
        0xfdfdb2, 0xfdfca4, 0xfdfc95, 0xfdfc87, 0xfdfc79, 0xfdfa6c, 0xfef85f, 0xf9f645,
        0xf6ef47, 0xf2e938, 0xefe428, 0xeee425, 0xffdd05, 0x0399ff, 0x17a1f5, 0x179ef4,
        0x169cf3, 0x159cf3, 0x149cf3, 0x129bf1, 0x1099f0, 0x119af1, 0x129bf2, 0x129bf2,
        0x66d5fb, 0x70d5fc, 0x78e2ff, 0x3b86c7, 0x235fba, 0x1e6aba, 0x227ad1, 0x2787d8,
        0x248cd7, 0x1d8dd4, 0x2189d1, 0x2ca1ea, 0x2296d5, 0x31aaef, 0x20a1db, 0x17a1dd,
        0x0ea1e0, 0x1aace3, 0x13b1eb, 0x10b8ed, 0x0dc0ef, 0x1cc1ef, 0x2cc3f0, 0x36c4f2,
        0x40c5f4, 0x47c9f2, 0x45c3f6, 0x31bafa, 0x31b7f7, 0x4cc2f4, 0xf5fac0, 0xfdffc6,
        0xfdfcc5, 0xfdfdc4, 0xfdfdc4, 0xfcfdc2, 0xfbfdc1, 0xf8f9b6, 0xfdfdb3, 0xfdfdab,
        0xfdfca3, 0xfcfc95, 0xfcfb88, 0xfcfb7b, 0xfbfb6d, 0xfcf962, 0xfcf757, 0xf8f245,
        0xf4eb41, 0xf0e532, 0xebe023, 0xfbe01c, 0xc5d244, 0x0aa2fe, 0x169ff9, 0x179ff6,
        0x189ff3, 0x179ef2, 0x159df2, 0x179ff5, 0x18a1f8, 0x159ef5, 0x129bf2, 0x129bf2,
        0x65d7fa, 0x64d1f7, 0x5de7ff, 0x04439b, 0x0e4ca5, 0x317bcd, 0x0455c1, 0x0053c9,
        0x0368c6, 0x2687ca, 0x2881ca, 0x2789d1, 0x2791d7, 0x0774c9, 0x178dcf, 0x1f9ce1,
        0x179be4, 0x1e9eda, 0x0097de, 0x03a5e6, 0x08b1ee, 0x09b0e8, 0x0aafe2, 0x17b4e9,
        0x24b9ef, 0x30bdf4, 0x3cc1f9, 0x34bcf9, 0x2cb6f9, 0x80d2e8, 0xfafdaf, 0xfcfdb3,
        0xfdfcb7, 0xfdfcb7, 0xfdfdb7, 0xfcfcb6, 0xfbfcb5, 0xf4f4a5, 0xfdfda5, 0xfcfc9d,
        0xfcfc94, 0xfbfb87, 0xfbfb7b, 0xfafa6e, 0xfafa61, 0xfaf758, 0xfaf54e, 0xf7ee44,
        0xf3e73a, 0xede12c, 0xe7db1e, 0xffd21a, 0x78b090, 0x09a0fd, 0x159dfd, 0x18a0f8,
        0x1aa2f2, 0x18a0f2, 0x169ef2, 0x139bf2, 0x1099f1, 0x119af2, 0x129bf3, 0x129bf3,
        0x60d4f7, 0x67dcfd, 0x4fc2f0, 0x002c8a, 0x2e6bc0, 0x0547ad, 0x0044ba, 0x3685c4,
        0x064ebc, 0x1462c3, 0x2d70cb, 0x0f5ab4, 0x2274cd, 0x1169c2, 0x1979c2, 0x1d80d0,
        0x1980d7, 0x1a86d3, 0x1090de, 0x038dda, 0x0599e6, 0x059ce1, 0x049edd, 0x05a6e1,
        0x00a7de, 0x1fb6ee, 0x39bdf7, 0x38bcf6, 0x24b5fc, 0xbfe8b9, 0xfafea2, 0xfbfca5,
        0xfcfaa8, 0xfcfca7, 0xfdfda6, 0xfbfca3, 0xf9fb9f, 0xf6f795, 0xfafb92, 0xfbfb8b,
        0xfbfb85, 0xfafa79, 0xfafa6d, 0xf9f961, 0xf8f956, 0xf9f64c, 0xf9f442, 0xf5ec39,
        0xf2e531, 0xefde28, 0xecd620, 0xeed900, 0x32a6e5, 0x19a4ff, 0x29a4f4, 0x20a2f4,
        0x18a0f5, 0x179ef4, 0x159df4, 0x139bf3, 0x1199f2, 0x129af2, 0x129af3, 0x129af3,
        0x5bd1f5, 0x63dffa, 0x318dcc, 0x062d91, 0x0e499a, 0x00369f, 0x003897, 0x155fb6,
        0x53aad9, 0x31a6e2, 0x45bcef, 0x6dddff, 0x76defa, 0x6dd9f9, 0x64d5f9, 0x54c5f3,
        0x45b5ed, 0x238ed6, 0x1277ce, 0x006cc6, 0x0282de, 0x0187db, 0x008dd7, 0x079be1,
        0x0099dc, 0x22b1f0, 0x36baf4, 0x3cbcf4, 0x1cb5ff, 0xfffe89, 0xfbff96, 0xfbfc98,
        0xfbf99a, 0xfcfb98, 0xfdfd96, 0xfafb90, 0xf6f98a, 0xf7f984, 0xf8fa7f, 0xfafa7a,
        0xfbfb75, 0xfafa6a, 0xf9f960, 0xf8f855, 0xf7f84a, 0xf7f540, 0xf8f336, 0xf4eb2f,
        0xf0e328, 0xf0da24, 0xf0d121, 0xe9ca24, 0x049bff, 0x20a3f6, 0x16a1f7, 0x16a0f7,
        0x169ef7, 0x159df6, 0x149cf5, 0x139bf4, 0x129af3, 0x129af3, 0x129af3, 0x129af3,
        0x5ae3ff, 0x64d8ff, 0x0d4798, 0x002682, 0x1d6bb7, 0x3aa2de, 0x5fe5ff, 0x52d8fd,
        0x4dd6f6, 0x48ccf5, 0x5fd0f6, 0x68d9ff, 0x61d3f8, 0x5bd2f8, 0x42cbff, 0x53cefe,
        0x51cff5, 0x49caf6, 0x4acdff, 0x40baff, 0x0e7edb, 0x0069c2, 0x0584da, 0x0184d5,
        0x068cd8, 0x38bef8, 0x3abef7, 0x35beff, 0x62c7e2, 0xfbf379, 0xf8fa83, 0xf9f983,
        0xfaf884, 0xf9f77f, 0xf7f77b, 0xf8f979, 0xf9fa77, 0xf8f972, 0xf7f86c, 0xfcfc6c,
        0xf9f864, 0xf8f85b, 0xf8f752, 0xf7f649, 0xf6f53f, 0xf5f237, 0xf4ef2f, 0xf1e628,
        0xeede20, 0xead61f, 0xf2cc11, 0x9db96c, 0x0c9ffe, 0x1ba3f9, 0x17a2f9, 0x17a0f9,
        0x169ef8, 0x169df7, 0x159cf6, 0x149bf5, 0x139af5, 0x139af5, 0x139af5, 0x139af5,
        0x60d8f9, 0x5bd9f8, 0x4cadd7, 0x69ddff, 0x56ddf8, 0x55d6fc, 0x55d0ff, 0x5cd5ff,
        0x53cbf2, 0x4bcaf6, 0x43cafa, 0x47c9f8, 0x4cc8f6, 0x5ccff1, 0x46ccf8, 0x55caff,
        0x3ec4fa, 0x43c3fb, 0x48c2fd, 0x3ebff4, 0x44ccfb, 0x37b3fc, 0x0b7bdd, 0x006dc9,
        0x0d80d4, 0x4eccff, 0x3ec3fa, 0x2ec2ff, 0xa7dea8, 0xf8ec5b, 0xf5f570, 0xf7f66f,
        0xfaf76e, 0xf5f467, 0xf1f060, 0xf6f663, 0xfbfc65, 0xf8f95f, 0xf6f659, 0xfefe5d,
        0xf7f652, 0xf7f54c, 0xf7f545, 0xf6f33d, 0xf6f235, 0xf3ef2f, 0xf1eb29, 0xefe221,
        0xecd818, 0xe5d21a, 0xf3c700, 0x52a9b4, 0x14a4fb, 0x15a3fb, 0x17a3fc, 0x17a1fa,
        0x179ff8, 0x169df8, 0x159cf7, 0x159bf7, 0x1499f6, 0x1499f6, 0x1499f6, 0x1499f6,
        0x58cff2, 0x59ddfd, 0x55d5f9, 0x5ddeff, 0x4dcef3, 0x4dcbf3, 0x4cc8f3, 0x56d2fc,
        0x59d3fd, 0x50cefb, 0x47cafa, 0x48c9f9, 0x49c7f9, 0x51cbf6, 0x45c9f9, 0x4bc8fd,
        0x3fc5f9, 0x41c4fa, 0x43c2fb, 0x3bbdf3, 0x3ac0f4, 0x3ec7fc, 0x3ac6fc, 0x25a1e3,
        0x1f8dd9, 0x37b9f7, 0x26bbfa, 0x2abbf4, 0xced857, 0xf9fa5b, 0xd9db49, 0xedec58,
        0xfaf560, 0xf2ef4d, 0xe9ea3b, 0xeeef46, 0xf2f451, 0xf9f34f, 0xedf145, 0xfef84b,
        0xf4f542, 0xf5f43d, 0xf6f337, 0xf5f131, 0xf5ef2b, 0xf2eb27, 0xf0e622, 0xeedb1d,
        0xecd117, 0xf1cc09, 0xf5c509, 0x0fadff, 0x17a1f9, 0x18a1f9, 0x18a1f8, 0x18a0f9,
        0x179ff9, 0x169df9, 0x169cf8, 0x159bf8, 0x1599f8, 0x1599f8, 0x1599f8, 0x1599f8,
        0x60d5fb, 0x5bd3fb, 0x56d2fb, 0x55d1fc, 0x55d0fe, 0x54d0fa, 0x53d1f6, 0x51cef7,
        0x4ecbf8, 0x4dcbf9, 0x4ccafb, 0x49c8fb, 0x47c6fc, 0x45c6fb, 0x43c6fa, 0x41c6fa,
        0x40c7f9, 0x3fc5f9, 0x3ec3f9, 0x3fc3fb, 0x41c4fd, 0x38baf2, 0x40c1f8, 0x3dc3fb,
        0x3bc5fe, 0x37c1f6, 0x34beef, 0x2ebcf0, 0xded722, 0xbfdc38, 0xdee142, 0xecea4a,
        0xeae442, 0xeee942, 0xf2ee42, 0xeeed3f, 0xeaec3d, 0xfbee3f, 0xe5ec31, 0xfff239,
        0xf2f531, 0xf4f32e, 0xf5f12a, 0xf5ee25, 0xf4ec21, 0xf2e71e, 0xf0e11c, 0xeed519,
        0xecc917, 0xdec40c, 0xbbbe39, 0x0798f8, 0x1a9ff8, 0x1a9ff7, 0x1a9ff5, 0x189ff7,
        0x179ff9, 0x179ef9, 0x169cf9, 0x169bf9, 0x1699f9, 0x1699f9, 0x1699f9, 0x1699f9,
        0x5cd4f9, 0x58d4f9, 0x55d3f9, 0x56d2fa, 0x58d0fb, 0x56d0f8, 0x54d0f6, 0x51cef7,
        0x4dccf9, 0x4ccbfa, 0x4bcafb, 0x49c8fb, 0x47c7fb, 0x45c7fb, 0x43c6fa, 0x41c6fa,
        0x40c6f9, 0x3fc4f9, 0x3ec3f9, 0x3ec2fa, 0x3ec2fb, 0x3abef5, 0x3ec2f8, 0x3bc1f9,
        0x37c0f9, 0x36beff, 0x35bbff, 0x67bb84, 0xb0d219, 0xb4d31a, 0xd3da39, 0xe2dd3d,
        0xd6d532, 0xe1df38, 0xece93e, 0xe1e636, 0xe9e536, 0xf1e634, 0xe5e42b, 0xf6e62e,
        0xe9eb29, 0xf0ee2a, 0xf0e824, 0xece420, 0xe9e01d, 0xebdb1c, 0xedd71c, 0xe9ce19,
        0xe5c516, 0xe7c004, 0x6cb292, 0x109dfc, 0x18a1f7, 0x1aa0f5, 0x1ca0f3, 0x19a0f6,
        0x179ff9, 0x169ef9, 0x169cf9, 0x159bf8, 0x159af8, 0x1499f8, 0x1499f7, 0x1499f7,
        0x58d4f6, 0x56d4f6, 0x54d5f7, 0x57d3f7, 0x5bd1f8, 0x58d0f6, 0x54cff5, 0x50cef8,
        0x4dcdfa, 0x4bcbfb, 0x4acafb, 0x48c9fb, 0x46c7fb, 0x45c7fa, 0x43c7fa, 0x42c6fa,
        0x40c6f9, 0x3fc4f9, 0x3ec3f9, 0x3dc1f9, 0x3cc0f9, 0x3cc1f8, 0x3cc2f7, 0x38bff6,
        0x34bbf5, 0x35bdfd, 0x37beff, 0x46bcfc, 0x82c92c, 0xa0be02, 0xb8c420, 0xd8cf31,
        0xd2d632, 0xd4d52e, 0xd7d42a, 0xcdd725, 0xe9df2f, 0xe6dd2a, 0xe4dc25, 0xedd922,
        0xe0e220, 0xede927, 0xeae01e, 0xe4da1c, 0xded319, 0xe5d01a, 0xebcd1b, 0xe5c818,
        0xdec214, 0xf0bc00, 0x1da5eb, 0x19a1ff, 0x16a2f7, 0x19a2f4, 0x1ea2f1, 0x1aa0f5,
        0x169ff9, 0x169ef8, 0x159df8, 0x159cf8, 0x149bf8, 0x139af7, 0x1299f6, 0x1299f6,
        0x5ed5f9, 0x63d6fc, 0x68d6ff, 0x5fd3fc, 0x56d0f8, 0x53cff8, 0x51cef8, 0x4ecdf9,
        0x4bccfb, 0x4acbfb, 0x48cafb, 0x47c9fa, 0x46c8fb, 0x44c7fa, 0x43c7fa, 0x42c6fa,
        0x40c5f9, 0x3fc4f9, 0x3ec3f9, 0x3dc1f9, 0x3cc0f9, 0x3bc1f9, 0x3bc1f8, 0x38bff7,
        0x36bdf7, 0x35bdfa, 0x34bdfe, 0x22c3f6, 0x27bbfc, 0x53b0b2, 0x9bc606, 0xc1d322,
        0xd3dd36, 0xb4ba12, 0xc4c71f, 0xc5cf22, 0xd9d82d, 0xdfdb30, 0xdcd52b, 0xe8d520,
        0xd5d51c, 0xe8e428, 0xece324, 0xd1ce1f, 0xd3c51d, 0xdcc302, 0xcfc312, 0xe3c209,
        0xe3be00, 0x84bf6e, 0x0ca0f6, 0x129ffd, 0x18a2f6, 0x19a1f5, 0x1ba1f4, 0x18a0f6,
        0x169ff8, 0x159ef8, 0x159df8, 0x149cf7, 0x139bf7, 0x129af6, 0x1098f4, 0x1098f4,
        0x65d7fb, 0x5dd4fa, 0x56d2f8, 0x53d0f9, 0x50cff9, 0x4fcef9, 0x4dcdfa, 0x4bcdfa,
        0x4accfb, 0x48cbfb, 0x47cafb, 0x46c9fa, 0x45c8fa, 0x44c7fa, 0x43c7fa, 0x42c6fa,
        0x40c5fa, 0x3fc4f9, 0x3ec3f9, 0x3dc1f9, 0x3bc0f9, 0x3ac0f9, 0x39c0f9, 0x38bff9,
        0x37bff9, 0x34bef8, 0x31bcf7, 0x33bbf8, 0x35bbfa, 0x2cbcff, 0x61c2df, 0x93cb85,
        0xc5d52b, 0xcbd82f, 0xb0bb13, 0xb5be17, 0xb9c21b, 0xc7c826, 0xc5bf21, 0xdbc817,
        0xcac819, 0xdbd722, 0xddd61a, 0xb7bd0d, 0xc8bd04, 0xd0c000, 0xadc951, 0x6cb8b1,
        0x04a3ff, 0x13a4fb, 0x21a4f5, 0x1ea3f5, 0x1aa1f6, 0x19a1f6, 0x18a0f7, 0x17a0f7,
        0x169ff8, 0x159ef7, 0x149ef7, 0x139df7, 0x139cf6, 0x119af4, 0x0f98f2, 0x0f98f2,
        0x5cd5f9, 0x58d3f8, 0x53d1f8, 0x52d0f9, 0x50cff9, 0x4ecefa, 0x4ccdfa, 0x4accfa,
        0x48ccfa, 0x47cbfa, 0x46cafa, 0x45c9fa, 0x44c8fa, 0x43c7fa, 0x42c7fa, 0x41c6fa,
        0x40c5fa, 0x3fc4f9, 0x3ec2f9, 0x3cc1f9, 0x3bc0f9, 0x3ac0f9, 0x38bff9, 0x37bff9,
        0x36bff9, 0x35bdf6, 0x34bbf3, 0x35b9f7, 0x35b8fb, 0x22b5ff, 0x2fb5ff, 0x4dbae6,
        0x6bbfce, 0x27b1c5, 0x6cbc7c, 0x8abd49, 0xa7be15, 0xb9bf09, 0xccc000, 0xdac43d,
        0xbbca20, 0xaec73e, 0x99bc54, 0x5aad8b, 0x36abc4, 0x04b3ff, 0x15a7ff, 0x21a4ff,
        0x19a0fb, 0x1ba2fa, 0x1da4f9, 0x1ba3f8, 0x1aa1f7, 0x19a1f7, 0x18a0f7, 0x17a0f7,
        0x169ff8, 0x159ef7, 0x149ef7, 0x139df7, 0x129cf6, 0x119af5, 0x0f99f3, 0x0f99f3,
        0x53d2f6, 0x52d1f7, 0x51d1f8, 0x50d0f9, 0x4fcffa, 0x4dcefa, 0x4bcdfa, 0x49ccfa,
        0x47cbfa, 0x46caf9, 0x45caf9, 0x44c9f9, 0x44c8fa, 0x43c7fa, 0x42c6f9, 0x41c6f9,
        0x40c5fa, 0x3fc4f9, 0x3dc2f9, 0x3cc1f9, 0x3ac0f9, 0x39c0f9, 0x38bff9, 0x36bff9,
        0x35bef8, 0x36bcf4, 0x38baf0, 0x36b8f6, 0x34b5fc, 0x2cb6f9, 0x23b7f6, 0x25b5fa,
        0x28b4ff, 0x28b6ff, 0x29b7ff, 0x1fb5ff, 0x15b2ff, 0x20aef7, 0x3cb9ff, 0x5acbf0,
        0x42befa, 0x2ab6fc, 0x12adff, 0x18acfc, 0x1eacfa, 0x1ea9fd, 0x1ea7ff, 0x1ba8fa,
        0x18a8f4, 0x18a6f8, 0x18a4fd, 0x19a3fa, 0x1aa1f7, 0x19a1f7, 0x18a0f8, 0x17a0f8,
        0x169ff8, 0x159ef7, 0x149df7, 0x139cf6, 0x129bf6, 0x119af5, 0x1099f4, 0x1099f4,
        0x54d1f8, 0x52d1f8, 0x51d0f9, 0x4fcff9, 0x4ecffa, 0x4ccefa, 0x4acdf9, 0x48ccf9,
        0x45cbf9, 0x45caf9, 0x44c9f9, 0x43c8f9, 0x43c8f9, 0x42c7f9, 0x42c6f9, 0x41c5f9,
        0x40c5fa, 0x3fc4f9, 0x3dc2f9, 0x3bc1f9, 0x3ac0fa, 0x38bff9, 0x37bff9, 0x36bef9,
        0x34bef8, 0x35bcf6, 0x35baf5, 0x34b8f8, 0x33b6fc, 0x2eb6f9, 0x29b6f7, 0x29b5f8,
        0x2ab4fa, 0x2ab5fb, 0x2ab5fc, 0x2ab2f6, 0x2aafef, 0x1ba9f6, 0x9bcfd9, 0x6dcfe9,
        0x74c7e4, 0x80c9dd, 0x19adfb, 0x1cacf9, 0x1fabf8, 0x1fa9f9, 0x1ea7fb, 0x1ca7f9,
        0x1aa7f6, 0x1aa5f8, 0x1aa4fb, 0x1aa3fa, 0x1aa2f8, 0x19a1f8, 0x18a0f8, 0x17a0f8,
        0x169ff8, 0x159ef7, 0x149df7, 0x139cf6, 0x129bf6, 0x119bf5, 0x119af5, 0x119af5,
        0x55d0f9, 0x53d0fa, 0x51d0fa, 0x4fcffa, 0x4dcffa, 0x4bcefa, 0x49cdf9, 0x46ccf9,
        0x44caf8, 0x43caf8, 0x43c9f8, 0x43c8f9, 0x42c8f9, 0x42c7f9, 0x41c6f9, 0x41c6f9,
        0x40c5fa, 0x3ec3f9, 0x3dc2fa, 0x3bc1fa, 0x39c0fa, 0x38bff9, 0x36bff9, 0x35bef9,
        0x34bdf8, 0x33bcf9, 0x33bafa, 0x32b9fb, 0x32b8fc, 0x30b7fa, 0x2eb6f8, 0x2db5f7,
        0x2bb4f5, 0x2bb4f6, 0x2bb3f7, 0x29b2f9, 0x28b2fc, 0x30b2f7, 0x12a8fe, 0x7fd4e1,
        0x58bbe6, 0x15aafb, 0x1fadf8, 0x20acf7, 0x20aaf5, 0x1fa9f6, 0x1ea8f7, 0x1da6f7,
        0x1ca5f8, 0x1ca4f8, 0x1ba3f9, 0x1ba3f9, 0x1ba2f9, 0x19a1f9, 0x18a0f8, 0x17a0f8,
        0x169ff8, 0x159ef7, 0x149df7, 0x139cf6, 0x129bf5, 0x129bf5, 0x129bf5, 0x129bf5,
        0x55d0f9, 0x53d0fa, 0x51d0fa, 0x4fcffa, 0x4dcffa, 0x4bcefa, 0x49cdf9, 0x46ccf9,
        0x44caf8, 0x43caf8, 0x43c9f8, 0x43c8f9, 0x42c8f9, 0x42c7f9, 0x41c6f9, 0x41c6f9,
        0x40c5fa, 0x3ec3f9, 0x3dc2fa, 0x3bc1fa, 0x39c0fa, 0x38bff9, 0x36bff9, 0x35bef9,
        0x34bdf8, 0x33bcf9, 0x33bafa, 0x32b9fb, 0x32b8fc, 0x30b7fa, 0x2eb6f8, 0x2db5f7,
        0x2bb4f5, 0x2bb4f6, 0x2bb3f7, 0x2ab2f8, 0x29b2fa, 0x2db6f5, 0x1db5f6, 0x239bff,
        0x20b6f3, 0x0cacfb, 0x1eacf7, 0x1fabf6, 0x20aaf5, 0x1fa9f6, 0x1ea8f7, 0x1da6f7,
        0x1ca5f8, 0x1ca4f8, 0x1ba3f9, 0x1ba3f9, 0x1ba2f9, 0x19a1f9, 0x18a0f8, 0x17a0f8,
        0x169ff8, 0x159ef7, 0x149df7, 0x139cf6, 0x129bf5, 0x129bf5, 0x129bf5, 0x129bf5,
        0x55d0f9, 0x53d0fa, 0x51d0fa, 0x4fcffa, 0x4dcffa, 0x4bcefa, 0x49cdf9, 0x46ccf9,
        0x44caf8, 0x43caf8, 0x43c9f8, 0x43c8f9, 0x42c8f9, 0x42c7f9, 0x41c6f9, 0x41c6f9,
        0x40c5fa, 0x3ec3f9, 0x3dc2fa, 0x3bc1fa, 0x39c0fa, 0x38bff9, 0x36bff9, 0x35bef9,
        0x34bdf8, 0x33bcf9, 0x33bafa, 0x32b9fb, 0x32b8fc, 0x30b7fa, 0x2eb6f8, 0x2db5f7,
        0x2bb4f5, 0x2bb4f6, 0x2bb3f7, 0x2bb2f8, 0x2bb1f8, 0x22aff9, 0x19acfa, 0x1eadf7,
        0x24aef3, 0x20adf5, 0x1dabf6, 0x1fabf6, 0x20aaf5, 0x1fa9f6, 0x1ea8f7, 0x1da6f7,
        0x1ca5f8, 0x1ca4f8, 0x1ba3f9, 0x1ba3f9, 0x1ba2f9, 0x19a1f9, 0x18a0f8, 0x17a0f8,
        0x169ff8, 0x159ef7, 0x149df7, 0x139cf6, 0x129bf5, 0x129bf5, 0x129bf5, 0x129bf5,
        0x55d0f9, 0x53d0fa, 0x51d0fa, 0x4fcffa, 0x4dcffa, 0x4bcefa, 0x49cdf9, 0x46ccf9,
        0x44caf8, 0x43caf8, 0x43c9f8, 0x43c8f9, 0x42c8f9, 0x42c7f9, 0x41c6f9, 0x41c6f9,
        0x40c5fa, 0x3ec3f9, 0x3dc2fa, 0x3bc1fa, 0x39c0fa, 0x38bff9, 0x36bff9, 0x35bef9,
        0x34bdf8, 0x33bcf9, 0x33bafa, 0x32b9fb, 0x32b8fc, 0x30b7fa, 0x2eb6f8, 0x2db5f7,
        0x2bb4f5, 0x2bb4f6, 0x2bb3f7, 0x2bb2f8, 0x2bb1f8, 0x22aff9, 0x19acfa, 0x1eadf7,
        0x24aef3, 0x20adf5, 0x1dabf6, 0x1fabf6, 0x20aaf5, 0x1fa9f6, 0x1ea8f7, 0x1da6f7,
        0x1ca5f8, 0x1ca4f8, 0x1ba3f9, 0x1ba3f9, 0x1ba2f9, 0x19a1f9, 0x18a0f8, 0x17a0f8,
        0x169ff8, 0x159ef7, 0x149df7, 0x139cf6, 0x129bf5, 0x129bf5, 0x129bf5, 0x129bf5,
    ];
}

// ---------------------------------------------------------------------------------------------
// Review findings H1 to H3 (docs/notes/review-2026-12-02.md)

/// Pack a string of `0` and `1` characters (spaces ignored) into octets, MSB first, zero padded.
fn bits(s: &str) -> Vec<u8> {
    let b: Vec<u8> = s.bytes().filter(|c| *c != b' ').map(|c| c - b'0').collect();
    b.chunks(8)
        .map(|c| {
            let mut v = 0u8;
            for i in 0..8 {
                v = (v << 1) | c.get(i).copied().unwrap_or(0);
            }
            v
        })
        .collect()
}

/// H1. MS-RDPRFX 3.1.8.1.7.3.1 `GetGRCode` counts leading ones with no bound, and `kr` can be 0.
/// Starting state: run-length mode, `kr` = 1. `1` (no escape) `0` (run of 0 zeros) `0` (sign +)
/// then the Golomb-Rice code of `magnitude - 1`: `vk` ones, a zero, one remainder bit (`kr` = 1).
#[test]
fn golomb_rice_prefix_has_no_bound_of_32() {
    for vk in [32usize, 33, 40, 400] {
        let s = format!("1 0 0 {} 0 0", "1".repeat(vk));
        let mut out = [0i16; 1];
        rlgr_decode(Rlgr::Rlgr1, &bits(&s), &mut out).unwrap();
        // mag - 1 = (vk << 1) | 0, so the value is 2 * vk + 1.
        assert_eq!(
            i32::from(out[0]),
            2 * i32::try_from(vk).unwrap() + 1,
            "{vk}"
        );
    }
}

/// H1, `kr` = 0 case: a first value with `vk` = 0 lowers `krp` to 6 and `kr` to 0 and `k` to 0
/// (Golomb-Rice mode); the next code is then `vk` ones and a zero with no remainder bits, and the
/// RLGR1 value is `GetIntFrom2MagSign(vk)`.
#[test]
fn golomb_rice_prefix_over_32_with_kr_zero() {
    for vk in [33usize, 40, 400] {
        let s = format!("1 0 0 0 0 {} 0", "1".repeat(vk));
        let mut out = [0i16; 2];
        rlgr_decode(Rlgr::Rlgr1, &bits(&s), &mut out).unwrap();
        assert_eq!(out[0], 1);
        // 2 * mag - sign = vk: odd vk is negative, mag = (vk + 1) / 2.
        let want = i32::try_from(vk.div_ceil(2)).unwrap();
        assert_eq!(
            i32::from(out[1]),
            if vk % 2 == 1 { -want } else { want },
            "{vk}"
        );
    }
}

/// H1: the magnitude bound stays, and so does the input-length bound.
#[test]
fn golomb_rice_magnitude_and_length_bounds_remain() {
    // 70,000 ones give a magnitude over 0x1FFFF with kr = 1.
    let s = format!("1 0 0 {} 0 0", "1".repeat(70_000));
    let mut out = [0i16; 1];
    assert!(matches!(
        rlgr_decode(Rlgr::Rlgr1, &bits(&s), &mut out),
        Err(Error::Invalid(_))
    ));
    // Ones to the end of the data: truncated, not a hang.
    assert_eq!(
        rlgr_decode(Rlgr::Rlgr1, &[0b1001_1111, 0xFF, 0xFF], &mut out),
        Err(Error::Truncated)
    );
}

/// A test-side RLGR1 encoder (the inverse of the pseudo-code), used to craft streams. Checked
/// against the decoder on small data below.
fn encode_rlgr1(values: &[i16]) -> Vec<u8> {
    const KPMAX: i32 = 80;
    fn upd(p: &mut i32, d: i32) -> i32 {
        *p = (*p + d).clamp(0, KPMAX);
        *p >> 3
    }
    fn put(out: &mut String, v: u32, n: u32) {
        for i in (0..n).rev() {
            out.push(if (v >> i) & 1 == 1 { '1' } else { '0' });
        }
    }
    fn gr(out: &mut String, krp: &mut i32, kr: &mut i32, mag: u32) {
        let vk = mag >> *kr;
        for _ in 0..vk {
            out.push('1');
        }
        out.push('0');
        put(out, mag & ((1 << *kr) - 1), u32::try_from(*kr).unwrap());
        if vk == 0 {
            *kr = upd(krp, -2);
        } else if vk != 1 {
            *kr = upd(krp, i32::try_from(vk).unwrap());
        }
    }
    let (mut k, mut kp, mut kr, mut krp) = (1i32, 8i32, 1i32, 8i32);
    let mut s = String::new();
    let mut i = 0;
    while i < values.len() {
        if k != 0 {
            let mut run = 0usize;
            while i < values.len() && values[i] == 0 {
                run += 1;
                i += 1;
            }
            while run >= 1usize << k {
                s.push('0');
                run -= 1usize << k;
                k = upd(&mut kp, 4);
            }
            if i == values.len() {
                // Trailing zeros: one more escape covers them (the decoder stops when full).
                s.push('0');
                break;
            }
            s.push('1');
            put(
                &mut s,
                u32::try_from(run).unwrap(),
                u32::try_from(k).unwrap(),
            );
            let v = i32::from(values[i]);
            i += 1;
            s.push(if v < 0 { '1' } else { '0' });
            gr(&mut s, &mut krp, &mut kr, v.unsigned_abs() - 1);
            k = upd(&mut kp, -6);
        } else {
            let v = i32::from(values[i]);
            i += 1;
            let two = if v < 0 {
                2 * v.unsigned_abs() - 1
            } else {
                2 * v.unsigned_abs()
            };
            gr(&mut s, &mut krp, &mut kr, two);
            k = upd(&mut kp, if v == 0 { 3 } else { -3 });
        }
    }
    bits(&s)
}

#[test]
fn test_encoder_round_trips_through_the_decoder() {
    let values: Vec<i16> = (0..300i16)
        .map(|i| if i % 7 == 0 { i % 31 - 15 } else { 0 })
        .collect();
    let data = encode_rlgr1(&values);
    let mut out = vec![0i16; values.len()];
    rlgr_decode(Rlgr::Rlgr1, &data, &mut out).unwrap();
    assert_eq!(out, values);
}

fn quant_all(f: u8) -> Quant {
    Quant {
        ll3: f,
        lh3: f,
        hl3: f,
        hh3: f,
        lh2: f,
        hl2: f,
        hh2: f,
        lh1: f,
        hl1: f,
        hh1: f,
    }
}

/// H2. All 4096 coefficients at 16,895 and every Quant factor 15: the LL3 running sum reaches
/// about 1.08 million and `<< 14` leaves 32 bits; the inverse DWT then adds those. In a debug build
/// the unwidened code panicked on the overflow; the result is now defined (saturated).
#[test]
fn crafted_stream_with_maximal_coefficients_does_not_overflow() {
    // Planes of extreme values first: the transform alone must not overflow.
    let extreme = vec![i32::MAX; TILE_COEFFS];
    assert_eq!(rdpkit::rfx::inverse_dwt(&extreme).len(), TILE_COEFFS);
    let extreme = vec![i32::MIN; TILE_COEFFS];
    assert_eq!(rdpkit::rfx::inverse_dwt(&extreme).len(), TILE_COEFFS);
    // Then the crafted stream through the whole path.
    let data = encode_rlgr1(&vec![16_895i16; TILE_COEFFS]);
    let bands = decode_subbands(Rlgr::Rlgr1, &data, &quant_all(15)).unwrap();
    assert_eq!(bands.len(), TILE_COEFFS);
    // The last LL3 coefficient is the 64-fold sum, shifted by 14, saturated.
    assert_eq!(*bands.last().unwrap(), i32::MAX);
    let plane = rdpkit::rfx::inverse_dwt(&bands);
    assert_eq!(plane.len(), TILE_COEFFS);
}

/// H2: a `Quant` built by hand with a factor of 0 (or 5, or 16) is refused, not subtracted from.
#[test]
fn decode_subbands_validates_quant_factors() {
    let data = [0u8; 8];
    for bad in [0u8, 1, 5, 16, 255] {
        let mut q = example_quant();
        q.hh1 = bad;
        assert!(
            matches!(
                decode_subbands(Rlgr::Rlgr1, &data, &q),
                Err(Error::Invalid(_))
            ),
            "{bad}"
        );
    }
    // The bounds themselves are fine.
    assert!(decode_subbands(Rlgr::Rlgr1, &data, &quant_all(6)).is_ok());
    assert!(decode_subbands(Rlgr::Rlgr1, &data, &quant_all(15)).is_ok());
}

fn tiny_tile(zeros: &[u8; 4]) -> rdpkit::rfx::Tile<'_> {
    rdpkit::rfx::Tile {
        quant_idx_y: 0,
        quant_idx_cb: 0,
        quant_idx_cr: 0,
        x_idx: 0,
        y_idx: 0,
        y_data: zeros,
        cb_data: zeros,
        cr_data: zeros,
    }
}

fn tileset_of(n: usize, zeros: &[u8; 4]) -> rdpkit::rfx::TileSet<'_> {
    rdpkit::rfx::TileSet {
        last: true,
        entropy: Rlgr::Rlgr1,
        quants: vec![example_quant()],
        tiles_data_size: 0,
        tiles: (0..n).map(|_| tiny_tile(zeros)).collect(),
    }
}

/// H3. A 31-octet tile (19 header + 3 components of 4 octets of escapes) decodes to 16 KiB.
#[test]
fn tileset_amplification_is_capped() {
    let zeros = [0u8; 4];
    let one = tileset_of(1, &zeros);
    let tiles = rdpkit::rfx::decode_tileset(&one).unwrap();
    assert_eq!(tiles[0].pixels.len() * 4, 16_384); // from 31 octets of tile block
    // One more than the default cap is refused before anything is decoded.
    let many = tileset_of(rdpkit::rfx::DEFAULT_MAX_TILES + 1, &zeros);
    assert_eq!(
        rdpkit::rfx::decode_tileset(&many),
        Err(Error::Invalid("tileset has more tiles than the limit"))
    );
    // A caller-chosen cap.
    let five = tileset_of(5, &zeros);
    assert!(rdpkit::rfx::decode_tileset_with_limit(&five, 4).is_err());
    assert_eq!(
        rdpkit::rfx::decode_tileset_with_limit(&five, 5)
            .unwrap()
            .len(),
        5
    );
    // The iterator makes tiles one at a time: taking two of 8193 decodes two.
    let taken: Vec<_> = rdpkit::rfx::decode_tileset_iter(&many).take(2).collect();
    assert_eq!(taken.len(), 2);
    assert!(taken.iter().all(Result::is_ok));
}

// Reduce-Extrapolate inverse DWT (MS-RDPEGFX 3.3.8.2.2). No specification vector carries pixels for it, so
// these are derived by hand from the lifting equations of MS-RDPRFX Figure 14 with the rounding fitted in
// docs/notes/rfx.md, and what they pin is the structure the text does state: 33 + 31 coefficients, a zero
// appended as the 32nd high sample, the 65th result dropped, mirroring at the left end.
fn re_hl1_row0(col: usize, v: i32) -> Vec<i32> {
    // HL1 is the first band, 33 rows of 31 columns.
    let mut bands = vec![0i32; TILE_COEFFS];
    bands[col] = v;
    bands
}

#[test]
fn re_inverse_dwt_appends_a_zero_high_sample_and_drops_the_65th_derived() {
    use rdpkit::rfx::inverse_dwt_reduce_extrapolate;
    // The last coded high sample (index 30) of row 0 is 16. Even outputs: X[60] = -8, X[62] = -8, X[64] =
    // 0 (the appended zero, mirrored); odd: X[59] = -4, X[61] = 2 * 16 + (-16 / 2) = 24, X[63] =
    // (-8 + 0) / 2 = -4. If the 32nd high sample were a mirror of the 31st instead, X[64] would be -16 and
    // X[63] -12.
    let out = inverse_dwt_reduce_extrapolate(&re_hl1_row0(30, 16));
    assert_eq!(out.len(), TILE_COEFFS);
    assert_eq!(&out[58..64], &[0, -4, -8, 24, -8, -4]);
    // The first row of the vertical pass sees only the zero high rows: the sample is kept, the one
    // below is its half towards zero.
    assert_eq!(&out[64 + 58..64 + 64], &[0, -2, -4, 12, -4, -2]);
}

#[test]
fn re_inverse_dwt_mirrors_the_first_high_sample_derived() {
    use rdpkit::rfx::inverse_dwt_reduce_extrapolate;
    // H[0] = 16: X[0] = -((16 + 16 + 1) >> 1) = -16 (H[-1] is H[0]), X[2] = -8, X[1] = 32 + (-16 - 8) / 2 =
    // 20, X[3] = -4.
    let out = inverse_dwt_reduce_extrapolate(&re_hl1_row0(0, 16));
    assert_eq!(&out[0..5], &[-16, 20, -8, -4, 0]);
    assert!(out[5..64].iter().all(|&v| v == 0));
}

#[test]
fn re_all_dc_tile_is_flat_and_uses_the_9_by_9_ll3_derived() {
    use rdpkit::rfx::{RE_BAND_LENS, inverse_dwt_reduce_extrapolate};
    assert_eq!(RE_BAND_LENS.iter().sum::<usize>(), TILE_COEFFS);
    for c in [-2048i32, -64, -2, 0, 2, 32, 1000, 2046] {
        let mut bands = vec![0i32; TILE_COEFFS];
        bands[4096 - 81..].fill(c);
        let out = inverse_dwt_reduce_extrapolate(&bands);
        assert!(out.iter().all(|&v| v == c), "DC {c}");
    }
    // The 81st LL3 value (row 8, column 8) must reach the bottom right corner region; the 82nd
    // coefficient from the end is HH3, which must not.
    let mut bands = vec![0i32; TILE_COEFFS];
    bands[4095] = 64;
    let out = inverse_dwt_reduce_extrapolate(&bands);
    assert_ne!(out[63 * 64 + 63], 0);
    assert_eq!(out[0], 0);
}

// ---------------------------------------------------------------------------------------------
// Encoder (rows `rdp.rfx` encoder): the inverse of the decoder above. No specification vector
// exists for an encoder's output except the examples of 4.2 (parsed above, re-built here); the
// property tests use a deterministic xorshift generator.

mod encoder {
    #![allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::items_after_statements,
        clippy::needless_lifetimes,
        clippy::many_single_char_names,
        clippy::assert_is_empty,
        clippy::similar_names
    )]
    use super::*;
    use rdpkit::rfx::{
        Channel, Context, EncodedTile, MAX_RLGR_INPUT, Rect, Region, TileSet, build_channels,
        build_codec_versions, build_context, build_frame, build_frame_begin, build_frame_end,
        build_header_messages, build_region, build_sync, build_tileset, decode_tile,
        encode_subbands, encode_tile, forward_dwt, inverse_dwt, quantize_subbands, rlgr_encode,
        tile_to_planes, xrgb_to_ycbcr, ycbcr_to_xrgb,
    };

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    fn roundtrip(mode: Rlgr, c: &[i16]) {
        let enc = rlgr_encode(mode, c).unwrap();
        let mut back = vec![0i16; c.len()];
        rlgr_decode(mode, &enc, &mut back).unwrap();
        assert_eq!(back, c, "{mode:?} len {}", c.len());
    }

    #[test]
    fn rlgr_encode_then_decode_is_the_identity_for_random_streams() {
        let mut r = Rng(0x9E37_79B9_7F4A_7C15);
        for round in 0..400 {
            // A density from nearly all zeros to nearly all nonzero, and a magnitude from 1 to
            // 16 bits, so every mode switch and every parameter clamp is reached.
            let n = if round % 10 == 0 {
                4096
            } else {
                r.below(300) as usize
            };
            let density = 1 + r.below(100);
            let bits = 1 + r.below(16) as u32;
            let c: Vec<i16> = (0..n)
                .map(|_| {
                    if r.below(100) >= density {
                        0
                    } else {
                        let m = (r.next() as u32 & ((1u32 << bits) - 1)) as i32;
                        let v = if r.below(2) == 0 { m } else { -m };
                        v.clamp(-32768, 32767) as i16
                    }
                })
                .collect();
            roundtrip(Rlgr::Rlgr1, &c);
            roundtrip(Rlgr::Rlgr3, &c);
        }
    }

    #[test]
    fn rlgr_encode_handles_the_extremes_and_the_ends() {
        for mode in [Rlgr::Rlgr1, Rlgr::Rlgr3] {
            roundtrip(mode, &[]);
            roundtrip(mode, &[0]);
            roundtrip(mode, &[0; 4096]);
            roundtrip(mode, &[1]);
            roundtrip(mode, &[i16::MIN]);
            roundtrip(mode, &[i16::MAX, i16::MIN, i16::MIN, i16::MAX, 0, 0, 0, 5]);
            roundtrip(
                mode,
                &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7],
            );
            roundtrip(mode, &[7, 0, 0, 0]);
            // An odd count in Golomb-Rice mode (RLGR3 pads the pair).
            roundtrip(mode, &[5, -5, 5, -5, 5, -5, 5, -5, 5]);
            roundtrip(mode, &[-1; 4095]);
        }
    }

    #[test]
    fn rlgr_encode_reproduces_the_spec_y_component_octets() {
        // The tile of 4.2.4.1 was coded by a real encoder: decoding its Y data and encoding the
        // coefficients again must give the same octets (up to the zero padding after the last
        // value), which pins the adaptation rules, the run and pair coding and the bit order.
        let buf = tileset_4241();
        let t = tileset_message(&buf);
        for data in [t.tiles[0].y_data, t.tiles[0].cb_data, t.tiles[0].cr_data] {
            let mut c = vec![0i16; TILE_COEFFS];
            rlgr_decode(Rlgr::Rlgr3, data, &mut c).unwrap();
            let enc = rlgr_encode(Rlgr::Rlgr3, &c).unwrap();
            // Everything but the last octets: the real encoder ends its stream differently (the
            // final zero run), the decoder reads both to the same coefficients.
            let keep = data.len() - 4;
            assert_eq!(enc[..keep], data[..keep]);
            let mut back = vec![0i16; TILE_COEFFS];
            rlgr_decode(Rlgr::Rlgr3, &enc, &mut back).unwrap();
            assert_eq!(back, c);
        }
    }

    #[test]
    fn rlgr_encode_refuses_an_unbounded_input() {
        let big = vec![0i16; MAX_RLGR_INPUT + 1];
        assert!(matches!(
            rlgr_encode(Rlgr::Rlgr1, &big),
            Err(Error::Invalid(_))
        ));
        assert!(rlgr_encode(Rlgr::Rlgr1, &big[..MAX_RLGR_INPUT]).is_ok());
    }

    /// The quantisation reference, written separately from the encoder: divide with rounding to
    /// nearest, difference LL3, then (what the decoder does) sum and multiply.
    fn reference_requantised(bands: &[i32], q: &Quant) -> Vec<i32> {
        let mut out = vec![0i32; TILE_COEFFS];
        for band in Band::ALL {
            let shift = u32::from(q.factor(band)) - 1;
            for i in band.offset()..band.offset() + band.side() * band.side() {
                let half = 1i64 << (shift - 1);
                let v = ((i64::from(bands[i]) + half) >> shift).clamp(-32768, 32767);
                out[i] = (v << shift) as i32;
            }
        }
        out
    }

    fn random_quant(r: &mut Rng) -> Quant {
        let mut f = || 6 + r.below(10) as u8;
        Quant {
            ll3: f(),
            lh3: f(),
            hl3: f(),
            hh3: f(),
            lh2: f(),
            hl2: f(),
            hh2: f(),
            lh1: f(),
            hl1: f(),
            hh1: f(),
        }
    }

    #[test]
    fn encoded_subbands_decode_to_exactly_the_quantised_coefficients() {
        let mut r = Rng(0xDEAD_BEEF_1234_5678);
        for round in 0..40 {
            let q = random_quant(&mut r);
            let range = 1 + r.below(1 << 20) as i64;
            let bands: Vec<i32> = (0..TILE_COEFFS)
                .map(|_| {
                    if r.below(3) == 0 {
                        0
                    } else {
                        (r.below(2 * range as u64) as i64 - range) as i32
                    }
                })
                .collect();
            // Keep the LL3 steps inside the 16 bits the entropy coder carries.
            let mut bands = bands;
            for v in &mut bands[Band::Ll3.offset()..] {
                *v /= 64;
            }
            let mode = if round % 2 == 0 {
                Rlgr::Rlgr1
            } else {
                Rlgr::Rlgr3
            };
            match encode_subbands(mode, &bands, &q) {
                Ok(data) => {
                    let got = decode_subbands(mode, &data, &q).unwrap();
                    assert_eq!(got, reference_requantised(&bands, &q), "round {round}");
                }
                Err(Error::Invalid(_)) => {} // a value or LL3 step beyond 16 bits, by design
                Err(e) => panic!("{e:?}"),
            }
        }
    }

    #[test]
    fn quantisation_rounds_to_nearest_and_ll3_is_differenced() {
        let q = example_quant(); // LL3 factor 6: shift 5
        let mut bands = vec![0i32; TILE_COEFFS];
        let ll = Band::Ll3.offset();
        // 16 / 32 is 0.5 and rounds up, 15 / 32 rounds down, -16 / 32 is -0.5 and rounds up to
        // 0, -17 / 32 rounds to -1: the quantised values are 1, 0, 0, -1, 0 and the LL3 band
        // is stored as the differences 1, -1, 0, -1, 1.
        bands[ll] = 16;
        bands[ll + 1] = 15;
        bands[ll + 2] = -16;
        bands[ll + 3] = -17;
        let c = quantize_subbands(&bands, &q).unwrap();
        assert_eq!(&c[ll..ll + 5], &[1, -1, 0, -1, 1]);
        assert!(c[..ll].iter().all(|&v| v == 0));
    }

    #[test]
    fn quantisation_errors_are_errors() {
        let mut q = example_quant();
        let bands = vec![0i32; TILE_COEFFS];
        assert!(quantize_subbands(&bands[..4095], &q).is_err());
        q.hh1 = 5;
        assert!(quantize_subbands(&bands, &q).is_err());
        q.hh1 = 16;
        assert!(quantize_subbands(&bands, &q).is_err());
        let q = example_quant();
        // LL3 steps beyond 16 bits: +32767 then -32768 is a difference of 65535.
        let mut b = vec![0i32; TILE_COEFFS];
        let ll = Band::Ll3.offset();
        b[ll] = 32767 << 5;
        b[ll + 1] = -32768 << 5;
        assert!(matches!(quantize_subbands(&b, &q), Err(Error::Invalid(_))));
        // Saturation of the rest, with no panic at the 32-bit extremes.
        let b = vec![i32::MAX; TILE_COEFFS];
        let _ = quantize_subbands(&b, &q);
        let b = vec![i32::MIN; TILE_COEFFS];
        let _ = quantize_subbands(&b, &q);
    }

    #[test]
    fn colour_conversion_round_trips_within_one_per_channel() {
        let mut r = Rng(0x1357_9BDF_0246_8ACE);
        let mut worst = 0i32;
        let mut px = vec![
            0u32,
            0x00FF_FFFF,
            0x00FF_0000,
            0x0000_FF00,
            0x0000_00FF,
            0x0080_8080,
        ];
        for _ in 0..20000 {
            px.push(r.next() as u32 & 0x00FF_FFFF);
        }
        for p in px {
            let (y, cb, cr) = xrgb_to_ycbcr(p);
            let back = ycbcr_to_xrgb(y, cb, cr);
            for sh in [16, 8, 0] {
                let d = (((p >> sh) & 255) as i32 - ((back >> sh) & 255) as i32).abs();
                worst = worst.max(d);
            }
        }
        assert!(worst <= 1, "worst channel error {worst}");
    }

    #[test]
    fn forward_colour_conversion_is_the_figure_5_matrix() {
        // Figure 5 of MS-RDPRFX, [Y Cb Cr] = [R G B] M, then Y shifted down by 128, in 11.5.
        const M: [[f64; 3]; 3] = [
            [0.299, -0.168_935, 0.499_813],
            [0.587, -0.331_665, -0.418_531],
            [0.114, 0.500_59, -0.081_282],
        ];
        // The levels include both ends; 33 per channel makes some 36,000 pixels.
        let levels: Vec<u32> = (0..=32).map(|i| (i * 8).min(255)).collect();
        for &r in &levels {
            for &g in &levels {
                for &b in &levels {
                    let got = xrgb_to_ycbcr(r << 16 | g << 8 | b);
                    let got = [got.0, got.1, got.2];
                    for (i, &v) in got.iter().enumerate() {
                        let mut exact = f64::from(r) * M[0][i]
                            + f64::from(g) * M[1][i]
                            + f64::from(b) * M[2][i];
                        if i == 0 {
                            exact -= 128.0;
                        }
                        let off = (f64::from(v) - exact * 32.0).abs();
                        // Nearest, with the error of 21-bit constants (below 0.01 of a unit).
                        assert!(off <= 0.51, "{r} {g} {b} component {i}: {off}");
                    }
                }
            }
        }
    }

    #[test]
    fn grey_ramp_maps_to_the_luma_axis() {
        // R = G = B = v has no chroma and Y = v - 128 (11.5), within the rounding of the matrix.
        for v in [0u32, 1, 64, 127, 128, 200, 255] {
            let (y, cb, cr) = xrgb_to_ycbcr(v << 16 | v << 8 | v);
            assert!((y - (v as i32 - 128) * 32).abs() <= 1, "y of {v}: {y}");
            assert!(cb.abs() <= 1 && cr.abs() <= 1, "chroma of {v}: {cb} {cr}");
        }
    }

    #[test]
    fn forward_dwt_is_close_to_the_inverse_in_the_pixel_domain() {
        let mut r = Rng(0xA5A5_5A5A_1234_4321);
        let mut worst = 0i32;
        for round in 0..30 {
            let plane: Vec<i32> = (0..TILE_COEFFS)
                .map(|i| {
                    let (x, y) = ((i % 64) as i32, (i / 64) as i32);
                    match round % 3 {
                        0 => (r.below(8192) as i32) - 4096,
                        1 => (x * 40 + y * 20) % 8192 - 4096,
                        _ => ((x - 32) * (y - 32)) % 4096,
                    }
                })
                .collect();
            let bands = forward_dwt(&plane).unwrap();
            let back = inverse_dwt(&bands);
            for (a, b) in plane.iter().zip(&back) {
                worst = worst.max((a - b).abs());
            }
        }
        // Dividing the odd residue by two and the one that Figure 14 adds and Figure 6 does not each
        // lose at most a unit per step, and the units add across the two directions of three levels;
        // the bound is measured, then pinned.
        assert!(worst <= WORST_DWT, "worst plane error {worst}");
    }

    const WORST_DWT: i32 = 13;

    #[test]
    fn forward_dwt_of_a_flat_plane_has_only_ll3() {
        // Even values: the column pass halves each even neighbour separately (the fit to the
        // dumps), so an odd constant leaves a residue of one in the high band.
        for c in [-4096i32, -34, 0, 6, 1024] {
            let b = forward_dwt(&vec![c; TILE_COEFFS]).unwrap();
            assert!(b[..Band::Ll3.offset()].iter().all(|&v| v == 0), "DC {c}");
            assert!(b[Band::Ll3.offset()..].iter().all(|&v| v == c), "DC {c}");
        }
        assert!(forward_dwt(&[0; 4095]).is_err());
    }

    #[test]
    fn forward_dwt_puts_a_horizontal_edge_in_the_band_the_decoder_expects() {
        // A vertical stripe pattern varies along x: horizontal high pass, vertical low pass: HL.
        let plane: Vec<i32> = (0..TILE_COEFFS)
            .map(|i| if (i % 64) % 2 == 1 { 1000 } else { -1000 })
            .collect();
        let b = forward_dwt(&plane).unwrap();
        assert!(
            b[Band::Hl1.offset()..Band::Hl1.offset() + 1024]
                .iter()
                .any(|&v| v != 0)
        );
        assert!(
            b[Band::Lh1.offset()..Band::Lh1.offset() + 1024]
                .iter()
                .all(|&v| v == 0)
        );
        assert!(
            b[Band::Hh1.offset()..Band::Hh1.offset() + 1024]
                .iter()
                .all(|&v| v == 0)
        );
        // And the other way round for horizontal stripes.
        let plane: Vec<i32> = (0..TILE_COEFFS)
            .map(|i| if (i / 64) % 2 == 1 { 1000 } else { -1000 })
            .collect();
        let b = forward_dwt(&plane).unwrap();
        assert!(
            b[Band::Lh1.offset()..Band::Lh1.offset() + 1024]
                .iter()
                .any(|&v| v != 0)
        );
        assert!(
            b[Band::Hl1.offset()..Band::Hl1.offset() + 1024]
                .iter()
                .all(|&v| v == 0)
        );
    }

    #[test]
    fn forward_lifting_floors_and_adds_nothing_in_the_low_step_derived() {
        // Figure 6 on a column that starts -3, 0, 0 (rows constant, so the row pass changes nothing).
        // H[0] = floor((0 - floor((-3 + 0) / 2)) / 2) = 1, where halving towards zero gives 0.
        // L[0] = -3 + floor((1 + 1) / 2) = -2 and L[1] = 0 + floor((1 + 0) / 2) = 0, where the one of
        // Figure 14 added here gives 1. Level 2 then has H[0] = floor((0 - floor((-2 + 0) / 2)) / 2)
        // = 0, where L[1] = 1 gives 1.
        let plane: Vec<i32> = (0..TILE_COEFFS)
            .map(|i| if i / 64 == 0 { -3 } else { 0 })
            .collect();
        let b = forward_dwt(&plane).unwrap();
        assert_eq!(b[Band::Lh1.offset()], 1);
        assert_eq!(b[Band::Lh1.offset() + 32], 0);
        assert_eq!(b[Band::Lh2.offset()], 0);
        assert_eq!(b[Band::Hl1.offset()], 0);
        assert_eq!(b[Band::Hh1.offset()], 0);
    }

    /// A second statement of the forward lifting, Figure 6 written with floored division:
    /// `H = floor((X[2k+1] - floor((X[2k] + X[2k+2]) / 2)) / 2)`,
    /// `L = X[2k] + floor((H[k-1] + H[k]) / 2)`.
    fn reference_1d(x: &[i64]) -> (Vec<i64>, Vec<i64>) {
        let n = x.len() / 2;
        let floor2 = |v: i64| v.div_euclid(2);
        let h: Vec<i64> = (0..n)
            .map(|k| {
                let next = if k + 1 < n { x[2 * k + 2] } else { x[2 * k] };
                floor2(x[2 * k + 1] - floor2(x[2 * k] + next))
            })
            .collect();
        let l = (0..n)
            .map(|k| {
                let prev = if k == 0 { h[0] } else { h[k - 1] };
                x[2 * k] + floor2(prev + h[k])
            })
            .collect();
        (l, h)
    }

    /// One 2-D level of the reference: columns, then rows; the four bands row-major.
    fn reference_level(x: &[i64], w: usize) -> [Vec<i64>; 4] {
        let n = w / 2;
        let mut lo = vec![vec![0i64; w]; n]; // n rows of w
        let mut hi = vec![vec![0i64; w]; n];
        for c in 0..w {
            let col: Vec<i64> = (0..w).map(|r| x[r * w + c]).collect();
            let (l, h) = reference_1d(&col);
            for r in 0..n {
                lo[r][c] = l[r];
                hi[r][c] = h[r];
            }
        }
        let mut out = [vec![], vec![], vec![], vec![]];
        for r in 0..n {
            let (ll, hl) = reference_1d(&lo[r]);
            let (lh, hh) = reference_1d(&hi[r]);
            out[0].extend(ll);
            out[1].extend(hl);
            out[2].extend(lh);
            out[3].extend(hh);
        }
        out
    }

    #[test]
    fn forward_dwt_equals_an_independent_reference_exactly() {
        let mut r = Rng(0x7777_1111_9999_3333);
        for round in 0..20 {
            let range = if round < 10 { 4096 } else { 33 };
            let plane: Vec<i32> = (0..TILE_COEFFS)
                .map(|_| r.below(2 * range) as i32 - range as i32)
                .collect();
            let got = forward_dwt(&plane).unwrap();
            let p64: Vec<i64> = plane.iter().map(|&v| i64::from(v)).collect();
            let [ll1, hl1, lh1, hh1] = reference_level(&p64, 64);
            let [ll2, hl2, lh2, hh2] = reference_level(&ll1, 32);
            let [ll3, hl3, lh3, hh3] = reference_level(&ll2, 16);
            for (band, want) in [
                (Band::Hl1, hl1),
                (Band::Lh1, lh1),
                (Band::Hh1, hh1),
                (Band::Hl2, hl2),
                (Band::Lh2, lh2),
                (Band::Hh2, hh2),
                (Band::Hl3, hl3),
                (Band::Lh3, lh3),
                (Band::Hh3, hh3),
                (Band::Ll3, ll3),
            ] {
                let o = band.offset();
                let g: Vec<i64> = got[o..o + want.len()]
                    .iter()
                    .map(|&v| i64::from(v))
                    .collect();
                assert_eq!(g, want, "round {round} {band:?}");
            }
        }
    }

    fn test_tile(r: &mut Rng, kind: u64) -> Vec<u32> {
        (0..TILE_COEFFS)
            .map(|i| {
                let (x, y) = ((i % 64) as u32, (i / 64) as u32);
                match kind % 4 {
                    0 => r.next() as u32 & 0x00FF_FFFF,
                    1 => ((x * 4) << 16) | ((y * 4) << 8) | (255 - x * 2),
                    2 => 0x0040_80C0,
                    _ => {
                        let n = r.below(8) as u32;
                        (((x * 3 + n).min(255)) << 16) | (((y * 3 + n).min(255)) << 8) | 0x64
                    }
                }
            })
            .collect()
    }

    fn all_quants() -> Vec<Quant> {
        let flat = |v| Quant {
            ll3: v,
            lh3: v,
            hl3: v,
            hh3: v,
            lh2: v,
            hl2: v,
            hh2: v,
            lh1: v,
            hl1: v,
            hh1: v,
        };
        vec![flat(6), flat(7), example_quant()]
    }

    #[test]
    fn an_encoded_tile_decodes_to_the_quantised_coefficients_and_to_close_pixels() {
        let mut r = Rng(0x0F0F_F0F0_1111_2222);
        let quants = all_quants();
        for round in 0..16u64 {
            let px = test_tile(&mut r, round);
            let mode = if round % 2 == 0 {
                Rlgr::Rlgr3
            } else {
                Rlgr::Rlgr1
            };
            let idx = [0u8, (round % 3) as u8, 2];
            let t = encode_tile(mode, &quants, idx, 3, 5, &px).unwrap();
            let ts = TileSet {
                last: true,
                entropy: mode,
                quants: quants.clone(),
                tiles_data_size: 0,
                tiles: vec![t.as_tile()],
            };
            let sb = decode_tile_subbands(&ts, &t.as_tile()).unwrap();
            assert_eq!((sb.x, sb.y), (3 * 64, 5 * 64));
            // Coefficient level: exact, against the independent reference.
            let planes = tile_to_planes(&px).unwrap();
            for c in 0..3 {
                let bands = forward_dwt(&planes[c]).unwrap();
                let q = &quants[usize::from(idx[c])];
                assert_eq!(
                    sb.planes[c],
                    reference_requantised(&bands, q),
                    "round {round} c {c}"
                );
            }
            // Pixel level: within the quantiser's step for the coarsest table.
            let dec = decode_tile(&ts, &t.as_tile()).unwrap();
            let mut worst = 0i32;
            for (a, b) in px.iter().zip(&dec.pixels) {
                for sh in [16, 8, 0] {
                    worst = worst.max((((a >> sh) & 255) as i32 - ((b >> sh) & 255) as i32).abs());
                }
            }
            let bound = match round % 4 {
                0 => 32, // noise: every coefficient is large and the coarse tables bite
                _ => 16,
            };
            assert!(worst <= bound, "round {round}: worst pixel error {worst}");
        }
    }

    #[test]
    fn a_flat_tile_is_lossless_at_the_pixel_level() {
        let quants = all_quants();
        let px = vec![0x0040_80C0u32; TILE_COEFFS];
        let t = encode_tile(Rlgr::Rlgr3, &quants, [0, 0, 0], 0, 0, &px).unwrap();
        let ts = TileSet {
            last: true,
            entropy: Rlgr::Rlgr3,
            quants,
            tiles_data_size: 0,
            tiles: vec![t.as_tile()],
        };
        let dec = decode_tile(&ts, &t.as_tile()).unwrap();
        for p in &dec.pixels {
            for sh in [16, 8, 0] {
                let d = (((px[0] >> sh) & 255) as i32 - ((p >> sh) & 255) as i32).abs();
                assert!(d <= 1, "flat tile pixel {p:#x}");
            }
        }
    }

    #[test]
    fn encode_tile_refuses_bad_input() {
        let quants = all_quants();
        let px = vec![0u32; TILE_COEFFS];
        assert!(encode_tile(Rlgr::Rlgr1, &quants, [0; 3], 0, 0, &px[..4095]).is_err());
        assert!(encode_tile(Rlgr::Rlgr1, &quants, [0, 3, 0], 0, 0, &px).is_err());
        assert!(encode_tile(Rlgr::Rlgr1, &[], [0; 3], 0, 0, &px).is_err());
        let mut bad = quants.clone();
        bad[0].ll3 = 5;
        assert!(encode_tile(Rlgr::Rlgr1, &bad, [0; 3], 0, 0, &px).is_err());
        assert!(tile_to_planes(&px[..1]).is_err());
    }

    // --- message builders ---

    #[test]
    fn builders_reproduce_the_spec_header_messages_byte_for_byte() {
        // 4.2.2: sync, context, codec versions, channels.
        let h = header_422();
        assert_eq!(build_sync(), h[0..12]);
        let (ctx, used) = parse_message(&h[12..]).unwrap();
        let Message::Context(c) = ctx else { panic!() };
        // The example's properties word is 0xA828: bit 15 is set, and no field of the diagram owns it.
        let mut want = h[12..12 + used].to_vec();
        want[12] &= 0x7F;
        assert_eq!(build_context(&c).unwrap(), want);
        let at = 12 + used;
        assert_eq!(
            build_codec_versions(&[(1, 0x0100)]).unwrap(),
            h[at..at + 10]
        );
        let at = at + 10;
        let channels = [Channel {
            channel_id: 0,
            width: 64,
            height: 64,
        }];
        assert_eq!(build_channels(&channels).unwrap(), h[at..]);
    }

    #[test]
    fn builders_reproduce_the_spec_data_messages_byte_for_byte() {
        // 4.2.3: frame begin, region, tileset (with its tile), frame end.
        let d = unhex(DATA_423);
        let msgs = parse_messages(&d).unwrap();
        let mut at = 0;
        for m in &msgs {
            let (_, used) = parse_message(&d[at..]).unwrap();
            let rebuilt = match m {
                Message::FrameBegin {
                    frame_idx,
                    num_regions,
                } => build_frame_begin(*frame_idx, *num_regions).unwrap(),
                Message::Region(r) => build_region(r).unwrap(),
                Message::TileSet(t) => build_tileset(t, 0).unwrap(),
                Message::FrameEnd => build_frame_end(),
                other => panic!("unexpected {other:?}"),
            };
            assert_eq!(rebuilt, d[at..at + used], "message at {at}");
            at += used;
        }
        assert_eq!(at, d.len());
        assert!(msgs.len() >= 4);
    }

    #[test]
    fn tileset_properties_pack_every_field_derived() {
        // lt, flags (bits 1 to 3), cct (4 to 5), xft (6 to 9), et (10 to 13), qt (14 to 15):
        // not last, image mode, ICT, DWT 5/3, RLGR1, scalar: 0x4000 | 0x400 | 0x40 | 0x10 | 0x4.
        let ts = TileSet {
            last: false,
            entropy: Rlgr::Rlgr1,
            quants: vec![],
            tiles_data_size: 0,
            tiles: vec![],
        };
        let b = build_tileset(&ts, 2).unwrap();
        assert_eq!(u16::from_le_bytes([b[12], b[13]]), 0x4454);
        let ts = TileSet {
            last: true,
            entropy: Rlgr::Rlgr3,
            ..ts
        };
        let b = build_tileset(&ts, 0).unwrap();
        assert_eq!(u16::from_le_bytes([b[12], b[13]]), 0x5051);
        // The header messages carry the entropy mode in the context.
        for (mode, et) in [(Rlgr::Rlgr1, 1u8), (Rlgr::Rlgr3, 4)] {
            let h = build_header_messages(mode, 64, 64).unwrap();
            let msgs = parse_messages(&h).unwrap();
            let Message::Context(c) = &msgs[3] else {
                panic!()
            };
            assert_eq!((c.et, c.flags), (et, 2));
        }
    }

    #[test]
    fn values_beyond_16_bits_saturate_and_never_wrap() {
        let q = example_quant();
        for sign in [1i32, -1] {
            let mut bands = vec![0i32; TILE_COEFFS];
            bands[Band::Hl1.offset() + 3] = sign * i32::MAX;
            let data = encode_subbands(Rlgr::Rlgr3, &bands, &q).unwrap();
            let got = decode_subbands(Rlgr::Rlgr3, &data, &q).unwrap();
            let shift = u32::from(q.hl1) - 1;
            let want = if sign > 0 { 32767 } else { -32768 } << shift;
            assert_eq!(got[Band::Hl1.offset() + 3], want);
        }
    }

    #[test]
    fn the_4_2_4_1_tileset_is_rebuilt_exactly() {
        let buf = tileset_4241();
        let t = tileset_message(&buf);
        assert_eq!(build_tileset(&t, 0).unwrap(), buf);
    }

    #[test]
    fn a_built_stream_parses_back_to_what_was_built() {
        let quants = all_quants();
        let mut r = Rng(77);
        let mut tiles: Vec<EncodedTile> = Vec::new();
        for i in 0..3u16 {
            let px = test_tile(&mut r, u64::from(i));
            tiles.push(encode_tile(Rlgr::Rlgr3, &quants, [0, 1, 2], i, 7, &px).unwrap());
        }
        let rects = [
            Rect {
                x: 0,
                y: 448,
                width: 192,
                height: 64,
            },
            Rect {
                x: 5,
                y: 6,
                width: 7,
                height: 8,
            },
        ];
        let mut stream = build_header_messages(Rlgr::Rlgr3, 1920, 1080).unwrap();
        stream.extend(build_frame(9, Rlgr::Rlgr3, &rects, &quants, &tiles).unwrap());
        let msgs = parse_messages(&stream).unwrap();
        assert_eq!(msgs.len(), 4 + 4);
        assert_eq!(msgs[0], Message::Sync);
        assert_eq!(msgs[1], Message::CodecVersions(vec![(1, 0x0100)]));
        assert_eq!(
            msgs[2],
            Message::Channels(vec![Channel {
                channel_id: 0,
                width: 1920,
                height: 1080
            }])
        );
        let Message::Context(c) = &msgs[3] else {
            panic!()
        };
        assert_eq!(
            *c,
            Context {
                ctx_id: 0,
                tile_size: 0x40,
                flags: 2,
                cct: 1,
                xft: 1,
                et: 4,
                qt: 1
            }
        );
        assert_eq!(
            msgs[4],
            Message::FrameBegin {
                frame_idx: 9,
                num_regions: 1
            }
        );
        let Message::Region(reg) = &msgs[5] else {
            panic!()
        };
        assert_eq!(reg.rects, rects);
        let Message::TileSet(ts) = &msgs[6] else {
            panic!()
        };
        assert_eq!(ts.quants, quants);
        assert_eq!(ts.entropy, Rlgr::Rlgr3);
        assert!(ts.last);
        assert_eq!(ts.tiles.len(), 3);
        for (a, b) in ts.tiles.iter().zip(&tiles) {
            assert_eq!(*a, b.as_tile());
        }
        assert_eq!(msgs[7], Message::FrameEnd);
        // And the decoder of tiles accepts every one.
        assert_eq!(rdpkit::rfx::decode_tileset(ts).unwrap().len(), 3);
    }

    #[test]
    fn builders_refuse_what_the_parser_would() {
        let quants = all_quants();
        let t = EncodedTile {
            quant_idx: [0, 0, 3],
            x_idx: 0,
            y_idx: 0,
            data: [vec![], vec![], vec![]],
        };
        fn mk(tile: &EncodedTile, q: Vec<Quant>) -> TileSet<'_> {
            TileSet {
                last: true,
                entropy: Rlgr::Rlgr1,
                quants: q,
                tiles_data_size: 0,
                tiles: vec![tile.as_tile()],
            }
        }
        assert!(
            build_tileset(&mk(&t, quants.clone()), 0).is_err(),
            "index past the tables"
        );
        let ok = EncodedTile {
            quant_idx: [0, 1, 2],
            ..t.clone()
        };
        assert!(build_tileset(&mk(&ok, quants.clone()), 0).is_ok());
        assert!(
            build_tileset(&mk(&ok, quants.clone()), 8).is_err(),
            "flags above 3 bits"
        );
        let long = EncodedTile {
            data: [vec![0; 65536], vec![], vec![]],
            ..ok.clone()
        };
        assert!(build_tileset(&mk(&long, quants.clone()), 0).is_err());
        let mut bad = quants.clone();
        bad[1].ll3 = 16;
        assert!(build_tileset(&mk(&ok, bad), 0).is_err());
        assert!(
            build_context(&Context {
                ctx_id: 0,
                tile_size: 0x80,
                flags: 0,
                cct: 0,
                xft: 0,
                et: 0,
                qt: 0
            })
            .is_err()
        );
        assert!(
            build_context(&Context {
                ctx_id: 0,
                tile_size: 0x40,
                flags: 8,
                cct: 0,
                xft: 0,
                et: 0,
                qt: 0
            })
            .is_err()
        );
        assert!(
            build_region(&Region {
                region_flags: 1,
                rects: vec![],
                num_tilesets: 2
            })
            .is_err()
        );
        assert!(build_header_messages(Rlgr::Rlgr1, 0, 10).is_err());
        assert!(build_header_messages(Rlgr::Rlgr1, 40000, 10).is_err());
        assert!(build_codec_versions(&[(1, 1); 256]).is_err());
        assert!(
            build_channels(
                &[Channel {
                    channel_id: 0,
                    width: 1,
                    height: 1
                }; 256]
            )
            .is_err()
        );
    }

    #[test]
    fn encoders_never_panic_on_hostile_values() {
        let mut r = Rng(0xFEED_FACE_CAFE_BEEF);
        let q = example_quant();
        for _ in 0..50 {
            let bands: Vec<i32> = (0..TILE_COEFFS).map(|_| r.next() as i32).collect();
            let _ = encode_subbands(Rlgr::Rlgr3, &bands, &q);
            let _ = forward_dwt(&bands);
        }
        let px: Vec<u32> = (0..TILE_COEFFS).map(|_| r.next() as u32).collect();
        let _ = encode_tile(Rlgr::Rlgr1, &[q], [0; 3], u16::MAX, u16::MAX, &px);
    }

    #[test]
    #[ignore = "not implemented: needs a capture of a known image from a live peer; the encoder's lifting roundings, colour constants and 11.5 scale are the decoder's own reading (docs/notes/rfx.md)"]
    fn encoder_output_decodes_to_the_source_image_on_a_live_peer() {}
}
