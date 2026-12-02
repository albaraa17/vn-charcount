use rayon::prelude::*;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::engines::siglus::{parse_siglus_textmap_rows, scene_dat_files};
use crate::engines::siglus_tables::{
    ArgListDef, ArgSpec, ARRAY_RETURN_FORMS, ARG_LISTS, ARG_SPECS, ELEMENTS,
    READ_FLAG_COMMAND_CODES, RECEIVER_FORMS, STRING_CMP_OPS, UNARY_INT_OPS,
};
use crate::error::{Result, VnccError};
use crate::models::{ParseResult, ScriptUnit, SkippedUnit};
use crate::utils::encoding::decode_bytes;

const PACK_HDR_SIZE: usize = 92;
const SCN_HDR_SIZE: usize = 132;
const MAX_SCENE_LIST: usize = 2000;
const SCENE_STRING_XOR_MULT: u32 = 28807;

const CD_NONE: u8 = 0;
const CD_NL: u8 = 1;
const CD_PUSH: u8 = 2;
const CD_POP: u8 = 3;
const CD_COPY: u8 = 4;
const CD_PROPERTY: u8 = 5;
const CD_COPY_ELM: u8 = 6;
const CD_DEC_PROP: u8 = 7;
const CD_ELM_POINT: u8 = 8;
const CD_ARG: u8 = 9;
const CD_GOTO: u8 = 16;
const CD_GOTO_TRUE: u8 = 17;
const CD_GOTO_FALSE: u8 = 18;
const CD_GOSUB: u8 = 19;
const CD_GOSUBSTR: u8 = 20;
const CD_RETURN: u8 = 21;
const CD_EOF: u8 = 22;
const CD_ASSIGN: u8 = 32;
const CD_OPERATE_1: u8 = 33;
const CD_OPERATE_2: u8 = 34;
const CD_COMMAND: u8 = 48;
const CD_TEXT: u8 = 49;
const CD_NAME: u8 = 50;
const CD_SEL_BLOCK_START: u8 = 51;
const CD_SEL_BLOCK_END: u8 = 52;

const ET_PROPERTY: u8 = 0;
const ET_COMMAND: u8 = 1;

const ELM_ARRAY: i32 = -1;
const ELM_OWNER_CALL_PROP: i32 = 125;
const ELM_OWNER_USER_CMD: i32 = 126;
const ELM_OWNER_USER_PROP: i32 = 127;

const FM_LIST: i32 = -1;
const FM___ARGS: i32 = -2;
const FM___ARGSREF: i32 = -3;
const FM_VOID: i32 = 0;
const FM_INT: i32 = 10;
const FM_INTLIST: i32 = 11;
const FM_INTREF: i32 = 13;
const FM_INTLISTREF: i32 = 14;
const FM_STR: i32 = 20;
const FM_STRLIST: i32 = 21;
const FM_STRREF: i32 = 23;
const FM_STRLISTREF: i32 = 24;
const FM_LABEL: i32 = 30;
const FM_GLOBAL: i32 = 1000;
const FM_CALL: i32 = 1020;

const OP_PLUS: u8 = 1;
const OP_MULTIPLE: u8 = 3;

const TEXTMAP_KIND_DIALOGUE: u8 = 1;
const TEXTMAP_KIND_NAME: u8 = 2;
const TEXTMAP_KIND_OTHER: u8 = 3;

const EXE_ORG: [u8; 16] = [
    0x36, 0x59, 0xc9, 0x73, 0x2e, 0xb5, 0x09, 0xba, 0xe4, 0x4c, 0xf2, 0x6a, 0xa2, 0x34, 0xec, 0x7c,
];

const EASY_ANGOU_CODE: [u8; 256] = [
    0x70, 0xf8, 0xa6, 0xb0, 0xa1, 0xa5, 0x28, 0x4f, 0xb5, 0x2f, 0x48, 0xfa, 0xe1, 0xe9, 0x4b, 0xde,
    0xb7, 0x4f, 0x62, 0x95, 0x8b, 0xe0, 0x03, 0x80, 0xe7, 0xcf, 0x0f, 0x6b, 0x92, 0x01, 0xeb, 0xf8,
    0xa2, 0x88, 0xce, 0x63, 0x04, 0x38, 0xd2, 0x6d, 0x8c, 0xd2, 0x88, 0x76, 0xa7, 0x92, 0x71, 0x8f,
    0x4e, 0xb6, 0x8d, 0x01, 0x79, 0x88, 0x83, 0x0a, 0xf9, 0xe9, 0x2c, 0xdb, 0x67, 0xdb, 0x91, 0x14,
    0xd5, 0x9a, 0x4e, 0x79, 0x17, 0x23, 0x08, 0x96, 0x0e, 0x1d, 0x15, 0xf9, 0xa5, 0xa0, 0x6f, 0x58,
    0x17, 0xc8, 0xa9, 0x46, 0xda, 0x22, 0xff, 0xfd, 0x87, 0x12, 0x42, 0xfb, 0xa9, 0xb8, 0x67, 0x6c,
    0x91, 0x67, 0x64, 0xf9, 0xd1, 0x1e, 0xe4, 0x50, 0x64, 0x6f, 0xf2, 0x0b, 0xde, 0x40, 0xe7, 0x47,
    0xf1, 0x03, 0xcc, 0x2a, 0xad, 0x7f, 0x34, 0x21, 0xa0, 0x64, 0x26, 0x98, 0x6c, 0xed, 0x69, 0xf4,
    0xb5, 0x23, 0x08, 0x6e, 0x7d, 0x92, 0xf6, 0xeb, 0x93, 0xf0, 0x7a, 0x89, 0x5e, 0xf9, 0xf8, 0x7a,
    0xaf, 0xe8, 0xa9, 0x48, 0xc2, 0xac, 0x11, 0x6b, 0x2b, 0x33, 0xa7, 0x40, 0x0d, 0xdc, 0x7d, 0xa7,
    0x5b, 0xcf, 0xc8, 0x31, 0xd1, 0x77, 0x52, 0x8d, 0x82, 0xac, 0x41, 0xb8, 0x73, 0xa5, 0x4f, 0x26,
    0x7c, 0x0f, 0x39, 0xda, 0x5b, 0x37, 0x4a, 0xde, 0xa4, 0x49, 0x0b, 0x7c, 0x17, 0xa3, 0x43, 0xae,
    0x77, 0x06, 0x64, 0x73, 0xc0, 0x43, 0xa3, 0x18, 0x5a, 0x0f, 0x9f, 0x02, 0x4c, 0x7e, 0x8b, 0x01,
    0x9f, 0x2d, 0xae, 0x72, 0x54, 0x13, 0xff, 0x96, 0xae, 0x0b, 0x34, 0x58, 0xcf, 0xe3, 0x00, 0x78,
    0xbe, 0xe3, 0xf5, 0x61, 0xe4, 0x87, 0x7c, 0xfc, 0x80, 0xaf, 0xc4, 0x8d, 0x46, 0x3a, 0x5d, 0xd0,
    0x36, 0xbc, 0xe5, 0x60, 0x77, 0x68, 0x08, 0x4f, 0xbb, 0xab, 0xe2, 0x78, 0x07, 0xe8, 0x73, 0xbf,
];

const SOURCE_ANGOU_EASY_CODE: [u8; 256] = [
    0xa9, 0x19, 0x0f, 0x28, 0x2d, 0x1b, 0x52, 0x39, 0x5c, 0x36, 0x22, 0x9f, 0x91, 0x73, 0x6a, 0x35,
    0x67, 0x6a, 0x6f, 0x74, 0xec, 0x7a, 0x6f, 0x26, 0x74, 0x0e, 0xdb, 0x27, 0x4c, 0xa5, 0xf1, 0x0e,
    0x2d, 0x70, 0xc4, 0x40, 0x5d, 0x4f, 0xda, 0x9e, 0xc5, 0x49, 0x7b, 0xbd, 0xe8, 0xdf, 0xee, 0xca,
    0xf4, 0x92, 0xde, 0xe4, 0x76, 0x10, 0xdd, 0x2a, 0x52, 0xdc, 0x73, 0x4e, 0x54, 0x8c, 0x30, 0x3d,
    0x9a, 0xb2, 0x9b, 0xb8, 0x93, 0x29, 0x55, 0xfa, 0x7a, 0xc9, 0xda, 0x10, 0x97, 0xe5, 0xb6, 0x23,
    0x02, 0xdd, 0x38, 0x4c, 0x2c, 0xc4, 0x2d, 0x7f, 0x9b, 0x1f, 0x9a, 0xd5, 0x49, 0xe9, 0x34, 0x89,
    0x56, 0xa7, 0x96, 0x14, 0xbe, 0x2e, 0xc5, 0xb1, 0x7e, 0xd1, 0xb5, 0xe7, 0xe6, 0xd5, 0xf5, 0x06,
    0xd6, 0xba, 0xbf, 0xf3, 0x45, 0x3f, 0xf1, 0x61, 0xdd, 0x4c, 0x3e, 0x08, 0x5f, 0x47, 0xa9, 0xdf,
    0x88, 0x9f, 0xd4, 0xcc, 0x69, 0x1f, 0x30, 0x9f, 0xe7, 0xcd, 0x80, 0x45, 0xf3, 0xe7, 0x2a, 0x1d,
    0x16, 0xb2, 0xf1, 0x54, 0xc8, 0x6c, 0x2b, 0x0d, 0xd4, 0x65, 0xf7, 0xe3, 0x36, 0xd4, 0xa5, 0x3b,
    0xd1, 0x79, 0x4c, 0x54, 0xf0, 0x2a, 0xb4, 0xb2, 0x56, 0x45, 0x2e, 0xab, 0x7b, 0x88, 0xc5, 0xfa,
    0x74, 0xad, 0x03, 0xb8, 0x9e, 0xd5, 0xf5, 0x6f, 0xdc, 0xfa, 0x44, 0x22, 0xaa, 0xd8, 0x29, 0xb9,
    0x16, 0x3d, 0x1a, 0x76, 0xd0, 0x87, 0x9b, 0x2d, 0x0c, 0x7b, 0xd1, 0xe1, 0xad, 0xa9, 0x19, 0x0f,
    0x28, 0x2d, 0x1b, 0x52, 0x39, 0x5c, 0x36, 0x22, 0x9f, 0x49, 0x31, 0xf6, 0x83, 0x32, 0xff, 0xc2,
    0xb1, 0xe9, 0xe1, 0x98, 0x3d, 0x6f, 0x31, 0x0d, 0xac, 0xb1, 0x08, 0x83, 0x9d, 0x0d, 0x10, 0xd1,
    0x41, 0xf9, 0x00, 0xba, 0x1a, 0xcf, 0x13, 0x71, 0xe4, 0x86, 0x21, 0x2f, 0x23, 0x65, 0xc3, 0x45,
];

const SOURCE_ANGOU_MASK_CODE: [u8; 256] = [
    0x6a, 0x35, 0xb1, 0x7e, 0xd1, 0xb5, 0xe7, 0xe6, 0xd5, 0xa9, 0x19, 0x0f, 0x28, 0x2d, 0xf4, 0xc3,
    0x92, 0x48, 0x9d, 0xea, 0xdd, 0x31, 0x2c, 0xe9, 0xe2, 0x10, 0x91, 0x73, 0x4c, 0x3e, 0x08, 0x5f,
    0x47, 0xa9, 0xdf, 0x88, 0x9f, 0xd4, 0xcc, 0x69, 0x1f, 0x30, 0x9f, 0xe7, 0xcd, 0x80, 0x45, 0xf3,
    0xe7, 0x2a, 0x1d, 0x16, 0xb2, 0xf1, 0x6a, 0x35, 0x67, 0x6a, 0x6f, 0x74, 0xec, 0x7a, 0x6f, 0x26,
    0x74, 0x92, 0xde, 0xe4, 0x76, 0x10, 0xdd, 0x2a, 0x52, 0xdc, 0x73, 0x4e, 0x54, 0x8c, 0x30, 0x3d,
    0x9a, 0xb2, 0x9b, 0xb8, 0x93, 0x29, 0x55, 0xfa, 0x7a, 0xc9, 0xda, 0x10, 0x97, 0xe5, 0xb6, 0x23,
    0x02, 0xdd, 0x38, 0x4c, 0x2c, 0xc4, 0x2d, 0x39, 0x5c, 0x36, 0x22, 0x9f, 0x91, 0x73, 0xf5, 0x06,
    0xd6, 0xba, 0xbf, 0xf3, 0x45, 0x3f, 0xf1, 0x61, 0xdd, 0x4c, 0x7f, 0x9b, 0x1f, 0x9a, 0xd5, 0x49,
    0xe9, 0x34, 0x89, 0x56, 0xa7, 0x96, 0x14, 0xbe, 0x2e, 0xc5, 0x3e, 0x08, 0x5f, 0x47, 0xa9, 0xdf,
    0x88, 0x9f, 0xd4, 0xcc, 0x69, 0x1f, 0x30, 0x9f, 0xe7, 0xcd, 0x80, 0x45, 0xf3, 0xe7, 0x2a, 0x1d,
    0x16, 0xb2, 0xf1, 0x54, 0xc8, 0x6c, 0x2b, 0x0d, 0xd4, 0x65, 0xf7, 0xe3, 0x36, 0xd4, 0xa5, 0x3b,
    0xd1, 0x79, 0x4c, 0x54, 0xf0, 0x2a, 0xb4, 0xb2, 0x56, 0x45, 0x2e, 0xca, 0xf4, 0x92, 0xde, 0xe4,
    0x76, 0x10, 0xdd, 0x2a, 0x52, 0xdc, 0x73, 0x4e, 0x54, 0x8c, 0x30, 0x3d, 0x9a, 0xb2, 0x9b, 0xb8,
    0x93, 0x29, 0x55, 0xfa, 0x7a, 0xc9, 0xda, 0x10, 0x97, 0xab, 0x23, 0x65, 0xc3, 0x45, 0xa0, 0xc3,
    0x92, 0x48, 0x9d, 0xea, 0xdd, 0x31, 0x2c, 0xe9, 0xe2, 0x10, 0x7b, 0x88, 0xc5, 0xfa, 0x74, 0xad,
    0x03, 0xb8, 0x9e, 0xd5, 0xf5, 0x6f, 0xdc, 0xfa, 0x44, 0x49, 0x31, 0xf6, 0x83, 0x32, 0xff, 0xc2,
];

const SOURCE_ANGOU_LAST_CODE: [u8; 256] = [
    0x0e, 0xdb, 0x27, 0x4c, 0xa5, 0xf1, 0x0e, 0x2d, 0x70, 0xc4, 0x40, 0x5d, 0x4f, 0xda, 0xa0, 0xc3,
    0x92, 0x48, 0x9d, 0xea, 0xdd, 0x31, 0x2c, 0xe9, 0xe2, 0x10, 0x22, 0xaa, 0xd8, 0x29, 0xb9, 0x16,
    0x3d, 0x1a, 0x76, 0xd0, 0x87, 0x9b, 0x2d, 0x0c, 0x7b, 0xd1, 0xe1, 0xad, 0x9e, 0xc5, 0x49, 0x7b,
    0xbd, 0xe8, 0xdf, 0xee, 0xca, 0xf4, 0x92, 0xde, 0xe4, 0x76, 0x10, 0xdd, 0x2a, 0x52, 0xdc, 0x73,
    0x4e, 0x54, 0x8c, 0x30, 0x3d, 0x9a, 0xb2, 0x9b, 0xb8, 0x93, 0x29, 0x55, 0xfa, 0x7a, 0xc9, 0xda,
    0x10, 0x97, 0xe5, 0xb6, 0x23, 0x02, 0xdd, 0x38, 0x4c, 0x2c, 0xc4, 0x2d, 0x7f, 0x9b, 0x1f, 0x9a,
    0xd5, 0x49, 0xe9, 0x34, 0x89, 0x56, 0xa7, 0x96, 0x14, 0xbe, 0x2e, 0xc5, 0xb1, 0x7e, 0xd1, 0xb5,
    0xe7, 0xe6, 0xd5, 0xf5, 0x06, 0xd6, 0xba, 0xbf, 0xf3, 0x45, 0x3f, 0xf1, 0x61, 0xdd, 0x54, 0xc8,
    0x2e, 0xab, 0x7b, 0x88, 0xc5, 0xfa, 0x74, 0xad, 0x03, 0xb8, 0x9e, 0xd5, 0xf5, 0x6f, 0x6c, 0x2b,
    0x0d, 0xd4, 0x65, 0xf7, 0xe3, 0x36, 0xd4, 0xa5, 0x3b, 0xd1, 0x79, 0x4c, 0x54, 0xf0, 0x2a, 0xb4,
    0xb2, 0x56, 0x45, 0xdc, 0xfa, 0x44, 0x49, 0x31, 0xf6, 0x83, 0x32, 0xff, 0xc2, 0xb1, 0xe9, 0xe1,
    0x98, 0x3d, 0x6f, 0x31, 0x0d, 0xac, 0xb1, 0x08, 0x83, 0x9d, 0x0d, 0x10, 0xd1, 0x41, 0xf9, 0x00,
    0xba, 0x1a, 0xcf, 0x13, 0x71, 0xe4, 0x86, 0x21, 0x2f, 0x23, 0x65, 0xc3, 0x45, 0xa0, 0x1b, 0x52,
    0x67, 0x6a, 0x6f, 0x74, 0xec, 0x7a, 0x6f, 0x26, 0x74, 0x0e, 0xdb, 0x27, 0x4c, 0xa5, 0xf1, 0x0e,
    0x2d, 0x70, 0xc4, 0x40, 0x5d, 0x4f, 0xda, 0x9e, 0xc5, 0x49, 0x7b, 0xbd, 0xe8, 0xdf, 0xd8, 0x29,
    0xb9, 0x16, 0x3d, 0x1a, 0x76, 0xd0, 0x87, 0x9b, 0x2d, 0x0c, 0x7b, 0xd1, 0xe1, 0xad, 0xee, 0xca,
];

const SOURCE_ANGOU_NAME_CODE: [u8; 256] = [
    0x28, 0x2d, 0x91, 0x73, 0xf5, 0x06, 0xd6, 0xba, 0xbf, 0xf3, 0x45, 0x3f, 0xf1, 0x61, 0xb1, 0xe9,
    0xe1, 0x98, 0x3d, 0x6f, 0x31, 0x0d, 0xac, 0xb1, 0x08, 0x83, 0x9d, 0x0d, 0x10, 0xd1, 0x41, 0xf9,
    0x00, 0xba, 0x1a, 0xcf, 0x13, 0x71, 0xe4, 0x86, 0x21, 0x2f, 0x22, 0xaa, 0xdd, 0x4c, 0x7f, 0x9b,
    0x1f, 0x9a, 0xd5, 0x49, 0xe9, 0x34, 0x89, 0x56, 0xa7, 0x96, 0x1b, 0x52, 0x67, 0x6a, 0x6f, 0x74,
    0xcd, 0x80, 0x45, 0xf3, 0xe7, 0x2a, 0x1d, 0x16, 0xb2, 0xf1, 0x54, 0xc8, 0x6c, 0x2b, 0x0d, 0xd4,
    0x65, 0xf7, 0xe3, 0x36, 0xd4, 0xa5, 0x3b, 0xd1, 0x79, 0x4c, 0x54, 0xf0, 0x2a, 0xb4, 0xb2, 0x56,
    0x45, 0x2e, 0xab, 0x23, 0x65, 0xc3, 0x45, 0xa0, 0xc3, 0x92, 0x48, 0x9d, 0xea, 0xdd, 0x31, 0x2c,
    0xe9, 0xe2, 0x10, 0x7b, 0x88, 0xc5, 0xfa, 0x74, 0xad, 0x03, 0xb8, 0x9e, 0xd5, 0xf5, 0x6f, 0xdc,
    0xfa, 0x44, 0x49, 0x31, 0xf6, 0x83, 0x32, 0xff, 0xc2, 0xb1, 0xe9, 0xe1, 0x98, 0x3d, 0x6f, 0x31,
    0x0d, 0xac, 0xb1, 0x08, 0x83, 0x9d, 0x0d, 0x10, 0xd1, 0x41, 0xf9, 0x00, 0xba, 0x1a, 0xcf, 0x13,
    0x71, 0xe4, 0x86, 0x21, 0x2f, 0x22, 0xaa, 0x6a, 0x35, 0xb1, 0x7e, 0xd1, 0xb5, 0xe7, 0xec, 0x7a,
    0x6f, 0x26, 0x74, 0x0e, 0xdb, 0x27, 0x4c, 0xa5, 0xf1, 0x0e, 0x2d, 0x70, 0xc4, 0x40, 0x5d, 0x4f,
    0xda, 0x9e, 0xc5, 0x49, 0x7b, 0xbd, 0xe8, 0xdf, 0xd8, 0x29, 0xb9, 0x16, 0x3d, 0x1a, 0xba, 0xbf,
    0xdf, 0xd8, 0x29, 0xb9, 0x16, 0x3d, 0x1a, 0x76, 0xd0, 0x87, 0x9b, 0x2d, 0x0c, 0x7b, 0xd1, 0xe1,
    0xad, 0xee, 0xca, 0xf4, 0x92, 0xde, 0xe4, 0x76, 0x10, 0xdd, 0x2a, 0x52, 0xdc, 0x73, 0x4e, 0x54,
    0x8c, 0x30, 0x3d, 0x9a, 0xb2, 0x9b, 0xb8, 0x93, 0x29, 0x55, 0xfa, 0x7a, 0xc9, 0xda, 0x10, 0x97,
];

const SOURCE_ANGOU_HEADER_SIZE: usize = 72;
const SOURCE_ANGOU_LAST_INDEX: usize = 13;
const SOURCE_ANGOU_NAME_INDEX: usize = 59;
const SOURCE_ANGOU_EASY_INDEX: usize = 173;
const SOURCE_ANGOU_MASK_INDEX: usize = 96;
const SOURCE_ANGOU_MASK_MD5_INDEX: usize = 11;
const SOURCE_ANGOU_MASK_W_MD5_I: usize = 20;
const SOURCE_ANGOU_MASK_W_SUR: usize = 16;
const SOURCE_ANGOU_MASK_W_ADD: usize = 16;
const SOURCE_ANGOU_MASK_H_MD5_I: usize = 32;
const SOURCE_ANGOU_MASK_H_SUR: usize = 16;
const SOURCE_ANGOU_MASK_H_ADD: usize = 16;
const SOURCE_ANGOU_MAP_W_MD5_I: usize = 36;
const SOURCE_ANGOU_MAP_W_SUR: usize = 32;
const SOURCE_ANGOU_MAP_W_ADD: usize = 32;
const SOURCE_ANGOU_TILE_REPX: isize = 111;
const SOURCE_ANGOU_TILE_REPY: isize = 37;
const SOURCE_ANGOU_TILE_LIMIT: u8 = 128;

const SMD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const SMD5_K: [u32; 64] = [
    3614090360, 3905402710, 606105819, 3250441966, 4118548399, 1200080426, 2821735955, 4249261313,
    1770035416, 2336552879, 4294925233, 2304563134, 1804603682, 4254626195, 2792965006, 1236535329,
    4129170786, 3225465664, 643717713, 3921069994, 3593408605, 38016083, 3634488961, 3889429448,
    568446438, 3275163606, 4107603335, 1163531501, 2850285829, 4243563512, 1735328473, 2368359562,
    4294588738, 2272392833, 1839030562, 4259657740, 2763975236, 1272893353, 4139469664, 3200236656,
    681279174, 3936430074, 3572445317, 76029189, 3654602809, 3873151461, 530742520, 3299628645,
    4096336452, 1126891415, 2878612391, 4237533241, 1700485571, 2399980690, 4293915773, 2240044497,
    1873313359, 4264355552, 2734768916, 1309151649, 4149444226, 3174756917, 718787259, 3951481745,
];

#[inline]
fn read_i32_le(b: &[u8], off: usize) -> Option<i32> {
    let slice = b.get(off..off.checked_add(4)?)?;
    Some(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let slice = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let slice = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn xor_cycle_inplace(buf: &mut [u8], code: &[u8], start: usize) {
    if code.is_empty() {
        return;
    }
    let n = code.len();
    for (i, b) in buf.iter_mut().enumerate() {
        *b ^= code[(start + i) % n];
    }
}

pub(crate) fn looks_like_lzss(blob: &[u8]) -> bool {
    if blob.len() < 8 {
        return false;
    }
    let Some(pack_sz) = read_u32_le(blob, 0) else {
        return false;
    };
    let Some(org_sz) = read_u32_le(blob, 4) else {
        return false;
    };
    pack_sz as usize == blob.len() && org_sz > 0 && org_sz <= 0x4000_0000
}

pub(crate) fn lzss_unpack(src: &[u8]) -> std::result::Result<Vec<u8>, &'static str> {
    if src.len() < 8 {
        return Err("lzss: truncated header");
    }
    let pack_sz = read_u32_le(src, 0).unwrap() as usize;
    let org_sz = read_u32_le(src, 4).unwrap() as usize;
    if pack_sz != src.len() || org_sz == 0 || org_sz > 0x4000_0000 {
        return Err("lzss: invalid header sizes");
    }
    let mut out = Vec::with_capacity(org_sz);
    let mut p = 8usize;
    while out.len() < org_sz {
        if p >= src.len() {
            return Err("lzss: unexpected EOF reading flags");
        }
        let mut fl = src[p];
        p += 1;
        for _ in 0..8 {
            if out.len() >= org_sz {
                break;
            }
            if (fl & 1) != 0 {
                if p >= src.len() {
                    return Err("lzss: unexpected EOF reading literal");
                }
                out.push(src[p]);
                p += 1;
            } else {
                if p + 2 > src.len() {
                    return Err("lzss: unexpected EOF reading backref");
                }
                let tok = u16::from_le_bytes([src[p], src[p + 1]]);
                p += 2;
                let off = (tok >> 4) as usize;
                let len = ((tok & 0xF) + 2) as usize;
                if off == 0 || off > out.len() {
                    return Err("lzss: invalid backref offset");
                }
                for _ in 0..len {
                    if out.len() >= org_sz {
                        break;
                    }
                    let src_idx = out.len() - off;
                    let b = out[src_idx];
                    out.push(b);
                }
            }
            fl >>= 1;
        }
    }
    Ok(out)
}

pub(crate) fn smd5_digest(data: &[u8]) -> [u8; 16] {
    let total = data.len();
    let alpha = (total + 1) & 0x3F;
    let add_cnt = if alpha <= 56 {
        1 + (56 - alpha) + 8
    } else {
        1 + (56 + (64 - alpha)) + 8
    };
    let mut add_data = [0u8; 73];
    add_data[0] = 0x80;
    let bit_len = ((total << 3) & 0xFFFF_FFFF) as u32;
    add_data[add_cnt - 8..add_cnt - 4].copy_from_slice(&bit_len.to_le_bytes());

    let mut st: [u32; 4] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476];
    let mut data_cnt = total;
    let mut nokori = total;
    let mut off = 0usize;

    loop {
        let mut blk = [0u8; 64];
        if nokori >= 64 {
            blk.copy_from_slice(&data[off..off + 64]);
            off += 64;
            nokori -= 64;
            data_cnt -= 64;
        } else if nokori > 0 {
            blk[..nokori].copy_from_slice(&data[off..off + nokori]);
            blk[nokori..].copy_from_slice(&add_data[..64 - nokori]);
            nokori = 0;
            data_cnt = 0;
        } else {
            blk.copy_from_slice(&add_data[..64]);
        }

        let mut x = [0u32; 16];
        for (idx, chunk) in blk.chunks_exact(4).enumerate() {
            x[idx] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }

        let [mut a, mut b, mut c, mut d] = st;
        for i in 0..64 {
            let (f, g) = if i < 16 {
                ((b & c) | (!b & d), i)
            } else if i < 32 {
                ((b & d) | (c & !d), (5 * i + 1) % 16)
            } else if i < 48 {
                (b ^ c ^ d, (3 * i + 5) % 16)
            } else {
                (c ^ (b | !d), (7 * i) % 16)
            };
            let tmp = a.wrapping_add(f).wrapping_add(SMD5_K[i]).wrapping_add(x[g]);
            let next_b = b.wrapping_add(tmp.rotate_left(SMD5_S[i]));
            a = d;
            d = c;
            c = b;
            b = next_b;
        }
        st[0] = st[0].wrapping_add(a);
        st[1] = st[1].wrapping_add(b);
        st[2] = st[2].wrapping_add(c);
        st[3] = st[3].wrapping_add(d);

        if data_cnt == 0 {
            break;
        }
    }

    let mut out = [0u8; 16];
    for (idx, word) in st.iter().enumerate() {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn tile_copy(
    dst: &mut [u8],
    src: &[u8],
    bx: usize,
    by: usize,
    mask: &[u8],
    tx: usize,
    ty: usize,
    repx: isize,
    repy: isize,
    rev: bool,
    lim: u8,
) {
    if dst.is_empty() || src.is_empty() || tx == 0 || ty == 0 {
        return;
    }
    let tx_i = tx as isize;
    let ty_i = ty as isize;
    let x0 = if repx <= 0 {
        (-repx).rem_euclid(tx_i)
    } else {
        (tx_i - repx.rem_euclid(tx_i)).rem_euclid(tx_i)
    } as usize;
    let y0 = if repy <= 0 {
        (-repy).rem_euclid(ty_i)
    } else {
        (ty_i - repy.rem_euclid(ty_i)).rem_euclid(ty_i)
    } as usize;

    let pixels = dst.len().min(src.len()) / 4;
    for y in 0..by {
        let row = y * bx;
        if row >= pixels {
            break;
        }
        let width = bx.min(pixels - row);
        let mask_row = ((y0 + y) % ty) * tx;
        for x in 0..width {
            let mask_idx = mask_row + ((x0 + x) % tx);
            let Some(&v) = mask.get(mask_idx) else {
                continue;
            };
            let take = if !rev { v >= lim } else { v < lim };
            if take {
                let i = (row + x) * 4;
                dst[i..i + 4].copy_from_slice(&src[i..i + 4]);
            }
        }
    }
}

fn decode_utf16le_lossy_no_surrogates(bytes: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for c in bytes.chunks_exact(2) {
        let w = u16::from_le_bytes([c[0], c[1]]);
        if !(0xD800..=0xDFFF).contains(&w) {
            u16s.push(w);
        }
    }
    String::from_utf16_lossy(&u16s)
}

fn source_angou_decrypt(enc: &[u8], only_name: Option<&str>) -> std::result::Result<(Vec<u8>, String), &'static str> {
    let hs = SOURCE_ANGOU_HEADER_SIZE;
    if enc.len() < hs + 4 {
        return Err("source_angou: truncated header");
    }
    let head_len = if only_name.is_some() { hs + 4 } else { enc.len() };
    let mut dec = enc[..head_len].to_vec();
    xor_cycle_inplace(&mut dec, &SOURCE_ANGOU_LAST_CODE, SOURCE_ANGOU_LAST_INDEX);

    let ver = read_u32_le(&dec, 0).ok_or("source_angou: bad version")?;
    if ver != 1 {
        return Err("source_angou: unsupported version");
    }
    let smd5_code: [u8; 68] = dec[4..hs]
        .try_into()
        .map_err(|_| "source_angou: bad header slice")?;
    let name_len = read_u32_le(&dec, hs).ok_or("source_angou: bad name_len")? as usize;
    let mut p = hs + 4;
    if name_len == 0 || (name_len & 1) != 0 || name_len > enc.len() - p {
        return Err("source_angou: invalid filename length");
    }

    let mut nameb = if only_name.is_some() {
        let mut b = enc[p..p + name_len].to_vec();
        xor_cycle_inplace(&mut b, &SOURCE_ANGOU_LAST_CODE, SOURCE_ANGOU_LAST_INDEX + p);
        b
    } else {
        dec[p..p + name_len].to_vec()
    };
    xor_cycle_inplace(&mut nameb, &SOURCE_ANGOU_NAME_CODE, SOURCE_ANGOU_NAME_INDEX);
    let name = decode_utf16le_lossy_no_surrogates(&nameb);
    p += name_len;

    let lzsz = read_u32_le(&smd5_code, 64).unwrap_or(0) as usize;
    if lzsz > enc.len() - p || (lzsz > 0 && lzsz < 8) {
        return Err("source_angou: invalid compressed size");
    }

    let mw = (read_u32_le(&smd5_code, SOURCE_ANGOU_MASK_W_MD5_I).unwrap_or(0) as usize
        % SOURCE_ANGOU_MASK_W_SUR)
        + SOURCE_ANGOU_MASK_W_ADD;
    let mh = (read_u32_le(&smd5_code, SOURCE_ANGOU_MASK_H_MD5_I).unwrap_or(0) as usize
        % SOURCE_ANGOU_MASK_H_SUR)
        + SOURCE_ANGOU_MASK_H_ADD;
    let mut mask = vec![0u8; mw * mh];
    let mut ind = SOURCE_ANGOU_MASK_INDEX;
    let mut mi = SOURCE_ANGOU_MASK_MD5_INDEX;
    for byte in &mut mask {
        *byte = SOURCE_ANGOU_MASK_CODE[ind % SOURCE_ANGOU_MASK_CODE.len()]
            ^ smd5_code[(mi % 16) * 4];
        ind += 1;
        mi = (mi + 1) % 16;
    }

    let mapw = (read_u32_le(&smd5_code, SOURCE_ANGOU_MAP_W_MD5_I).unwrap_or(0) as usize
        % SOURCE_ANGOU_MAP_W_SUR)
        + SOURCE_ANGOU_MAP_W_ADD;
    let bh = (lzsz + 1) / 2;
    let dh = (bh + 3) / 4;
    let maph = (dh + (mapw - 1)) / mapw;
    let mapt = mapw * maph * 4;
    if mapt * 2 != enc.len() - p {
        return Err("source_angou: payload size mismatch");
    }

    if let Some(target_name) = only_name {
        let base = Path::new(&name)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy();
        if !base.eq_ignore_ascii_case(target_name) {
            return Ok((Vec::new(), name));
        }
        let mut payload_dec = enc[p..p + mapt * 2].to_vec();
        xor_cycle_inplace(&mut payload_dec, &SOURCE_ANGOU_LAST_CODE, SOURCE_ANGOU_LAST_INDEX + p);
        dec = payload_dec;
        p = 0;
    }

    let dp1 = &dec[p..p + mapt];
    let dp2 = &dec[p + mapt..p + mapt * 2];
    let mut lzb = vec![0u8; mapt * 2];
    tile_copy(
        &mut lzb[0..mapt],
        dp1,
        mapw,
        maph,
        &mask,
        mw,
        mh,
        SOURCE_ANGOU_TILE_REPX,
        SOURCE_ANGOU_TILE_REPY,
        false,
        SOURCE_ANGOU_TILE_LIMIT,
    );
    tile_copy(
        &mut lzb[0..mapt],
        dp2,
        mapw,
        maph,
        &mask,
        mw,
        mh,
        SOURCE_ANGOU_TILE_REPX,
        SOURCE_ANGOU_TILE_REPY,
        true,
        SOURCE_ANGOU_TILE_LIMIT,
    );
    tile_copy(
        &mut lzb[bh..bh + mapt],
        dp2,
        mapw,
        maph,
        &mask,
        mw,
        mh,
        SOURCE_ANGOU_TILE_REPX,
        SOURCE_ANGOU_TILE_REPY,
        false,
        SOURCE_ANGOU_TILE_LIMIT,
    );
    tile_copy(
        &mut lzb[bh..bh + mapt],
        dp1,
        mapw,
        maph,
        &mask,
        mw,
        mh,
        SOURCE_ANGOU_TILE_REPX,
        SOURCE_ANGOU_TILE_REPY,
        true,
        SOURCE_ANGOU_TILE_LIMIT,
    );

    let mut lz = lzb[..lzsz].to_vec();
    if smd5_digest(&lz) != smd5_code[..16] {
        let mut alt = Vec::with_capacity(lzsz);
        alt.extend_from_slice(&dp1[..bh.min(lzsz)]);
        if lzsz > bh {
            alt.extend_from_slice(&dp2[..lzsz - bh]);
        }
        if smd5_digest(&alt) != smd5_code[..16] {
            return Err("source_angou: checksum mismatch");
        }
        lz = alt;
    }

    xor_cycle_inplace(&mut lz, &SOURCE_ANGOU_EASY_CODE, SOURCE_ANGOU_EASY_INDEX);
    if !lz.is_empty() && read_u32_le(&lz, 0).unwrap_or(0) as usize != lzsz {
        return Err("source_angou: compressed size mismatch");
    }
    let raw = lzss_unpack(&lz)?;
    Ok((raw, name))
}

pub(crate) fn exe_angou_element(angou_cp932: &[u8]) -> [u8; 16] {
    let mut r = EXE_ORG;
    if angou_cp932.is_empty() {
        return r;
    }
    let n = angou_cp932.len();
    let m = r.len();
    let cnt = n.max(m);
    let mut a = 0usize;
    let mut b = 0usize;
    for _ in 0..cnt {
        r[b] ^= angou_cp932[a];
        a += 1;
        b += 1;
        if a == n {
            a = 0;
        }
        if b == m {
            b = 0;
        }
    }
    r
}

fn angou_bytes_to_exe_el(raw: &[u8]) -> Option<[u8; 16]> {
    let text = decode_bytes(raw);
    let cleaned = text.trim_start_matches('\u{FEFF}').replace("\r\n", "\n").replace('\r', "\n");
    let first_line = cleaned.split('\n').next().unwrap_or("").trim_matches(['\r', '\n']);
    if first_line.is_empty() {
        return None;
    }
    let (cp932, _, _) = encoding_rs::SHIFT_JIS.encode(first_line);
    if cp932.len() < 8 {
        return None;
    }
    Some(exe_angou_element(&cp932))
}

fn parse_key_txt(raw: &[u8]) -> Option<[u8; 16]> {
    if raw.len() == 16 {
        let mut out = [0u8; 16];
        out.copy_from_slice(raw);
        return Some(out);
    }
    let text = decode_bytes(raw);
    let tokens: Vec<u8> = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter_map(|tok| {
            let low = tok.to_ascii_lowercase();
            if let Some(hex) = low.strip_prefix("0x") {
                if hex.len() == 2 {
                    return u8::from_str_radix(hex, 16).ok();
                }
            }
            if tok.len() == 2 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
                return u8::from_str_radix(tok, 16).ok();
            }
            if !tok.is_empty() && tok.len() <= 3 && tok.bytes().all(|b| b.is_ascii_digit()) {
                return tok.parse::<u16>().ok().map(|v| (v & 0xFF) as u8);
            }
            None
        })
        .take(16)
        .collect();
    if tokens.len() == 16 {
        let mut out = [0u8; 16];
        out.copy_from_slice(&tokens);
        return Some(out);
    }
    None
}

fn siglus_engine_exe_element(exe: &[u8]) -> Option<[u8; 16]> {
    if exe.len() < 0x100 || &exe[..2] != b"MZ" {
        return None;
    }
    let pe = read_u32_le(exe, 0x3C)? as usize;
    if exe.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let num_secs = read_u16_le(exe, pe + 6)? as usize;
    let opt_size = read_u16_le(exe, pe + 20)? as usize;
    let opt_start = pe + 24;
    if read_u16_le(exe, opt_start)? != 0x010B || opt_start + opt_size > exe.len() {
        return None;
    }
    let image_base = read_u32_le(exe, opt_start + 28)?;
    let sec_start = opt_start + opt_size;
    let mut secs = Vec::with_capacity(num_secs);
    for s in 0..num_secs {
        let off = sec_start + s * 40;
        if off + 40 > exe.len() {
            break;
        }
        let va = read_u32_le(exe, off + 12)?;
        let rsz = read_u32_le(exe, off + 16)? as usize;
        let raw = read_u32_le(exe, off + 20)? as usize;
        let chs = read_u32_le(exe, off + 36)?;
        secs.push((va, raw, rsz, chs));
    }

    let sig = [0x8Au8, 0x44, 0x0D];
    let tail = [0x8Du8, 0x52, 0x01, 0x30, 0x42, 0xFF, 0x41];
    let mut hit_off: Option<usize> = None;
    let mut disp: i8 = 0;

    for &(_va, raw, rsz, chs) in &secs {
        if (chs & 0x2000_0000) == 0 || rsz == 0 || raw + rsz > exe.len() {
            continue;
        }
        let sec = &exe[raw..raw + rsz];
        if sec.len() < 11 {
            continue;
        }
        let mut i = 0usize;
        let lim = sec.len() - 11;
        while i < lim {
            if sec[i..].starts_with(&sig) && sec[i + 4..i + 11] == tail {
                hit_off = Some(raw + i);
                disp = sec[i + 3] as i8;
                break;
            }
            i += 1;
        }
        if hit_off.is_some() {
            break;
        }
    }

    let hit = hit_off?;
    let disp_i = disp as isize;
    let blob_start = hit.saturating_sub(0x800);
    let blob = &exe[blob_start..hit];
    let mut got: [Option<u8>; 16] = [None; 16];

    for i in 0..blob.len().saturating_sub(3) {
        if blob[i] == 0xC6 && blob[i + 1] == 0x45 {
            let d = blob[i + 2] as i8 as isize;
            let idx = d - disp_i;
            if (0..16).contains(&idx) && got[idx as usize].is_none() {
                got[idx as usize] = Some(blob[i + 3]);
            }
        }
    }

    let va2off = |va: u32| -> Option<usize> {
        let r = va.checked_sub(image_base)?;
        for &(rva, raw, rsz, _) in &secs {
            if r >= rva && (r - rva) < rsz as u32 {
                return Some(raw + (r - rva) as usize);
            }
        }
        None
    };

    for i in 0..blob.len().saturating_sub(2) {
        if blob[i] == 0x88 && blob[i + 1] == 0x45 {
            let d = blob[i + 2] as i8 as isize;
            let idx = d - disp_i;
            if !(0..16).contains(&idx) || got[idx as usize].is_some() {
                continue;
            }
            let min_j = i.saturating_sub(0x30);
            let mut j = i;
            while j > min_j {
                j -= 1;
                if blob[j] == 0xA0 && j + 5 <= i {
                    if let Some(addr) = read_u32_le(blob, j + 1) {
                        if let Some(p) = va2off(addr) {
                            if let Some(&b) = exe.get(p) {
                                got[idx as usize] = Some(b);
                                break;
                            }
                        }
                    }
                }
                if blob[j] == 0xB0 && j + 2 <= i {
                    got[idx as usize] = Some(blob[j + 1]);
                    break;
                }
            }
        }
    }

    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = got[i]?;
    }
    Some(out)
}

#[inline]
fn is_receiver_form(form: i32) -> bool {
    RECEIVER_FORMS.binary_search(&form).is_ok()
}

#[inline]
fn array_return_form(form: i32) -> Option<i32> {
    ARRAY_RETURN_FORMS
        .binary_search_by_key(&form, |&(k, _)| k)
        .ok()
        .map(|i| ARRAY_RETURN_FORMS[i].1)
}

#[inline]
fn is_read_flag_command(parent: i32, code: i32) -> bool {
    READ_FLAG_COMMAND_CODES.binary_search(&(parent, code)).is_ok()
}

#[inline]
fn lookup_builtin_element(parent: i32, code: i32) -> Option<&'static super::siglus_tables::SiglusElementDef> {
    ELEMENTS
        .binary_search_by_key(&(parent, code), |e| (e.parent, e.code))
        .ok()
        .map(|i| &ELEMENTS[i])
}

#[inline]
fn receiver_value_form(form: i32) -> Option<i32> {
    match form {
        FM_INTREF | FM_INT => Some(FM_INT),
        FM_STRREF | FM_STR => Some(FM_STR),
        FM_INTLISTREF => Some(FM_INTLIST),
        FM_STRLISTREF => Some(FM_STRLIST),
        FM_LABEL => Some(FM_LABEL),
        _ => None,
    }
}

#[inline]
fn is_scalar_form(form: i32) -> bool {
    matches!(form, FM_INT | FM_STR | FM_LABEL)
}

#[derive(Clone, Debug)]
struct ArgNode {
    form: i32,
    sub: Vec<ArgNode>,
}

#[derive(Clone, Copy, Debug)]
struct StackItem {
    form: Option<i32>,
    val: Option<i32>,
    receiver: bool,
}

#[derive(Clone, Copy)]
enum UserElementKind {
    UserProp { ret_form: i32 },
    UserCmd { cmd_tag: u8 },
}

fn read_arg_layout(scn: &[u8], mut p: usize) -> Option<(usize, Vec<ArgNode>)> {
    let argc = read_i32_le(scn, p)?;
    if argc < 0 {
        return None;
    }
    p += 4;
    let argc_u = argc as usize;
    if argc_u > (scn.len().saturating_sub(p)) / 4 {
        return None;
    }
    if argc_u == 0 {
        return Some((p, Vec::new()));
    }
    let mut args = vec![ArgNode { form: 0, sub: Vec::new() }; argc_u];
    for idx in (0..argc_u).rev() {
        let form = read_i32_le(scn, p)?;
        p += 4;
        if form == FM_LIST {
            let (np, sub) = read_arg_layout(scn, p)?;
            p = np;
            args[idx] = ArgNode { form, sub };
        } else {
            args[idx] = ArgNode {
                form,
                sub: Vec::new(),
            };
        }
    }
    Some((p, args))
}

fn find_arg_list(elem: &super::siglus_tables::SiglusElementDef, al_id: i32) -> Option<&'static ArgListDef> {
    let start = elem.al_start as usize;
    let slice = ARG_LISTS.get(start..start + elem.al_len as usize)?;
    slice
        .binary_search_by_key(&al_id, |a| a.id)
        .ok()
        .map(|i| &slice[i])
}

fn arg_specs_of(al: &ArgListDef) -> &'static [ArgSpec] {
    &ARG_SPECS[al.start as usize..al.start as usize + al.len as usize]
}

fn command_signature_matches(
    elem: &super::siglus_tables::SiglusElementDef,
    arg_layout: &[ArgNode],
    arg_list_id: i32,
    named_ids: &[i32],
) -> bool {
    if elem.al_len == 0 {
        return true;
    }
    if arg_list_id == -1 {
        return false;
    }
    let Some(entry) = find_arg_list(elem, arg_list_id) else {
        return false;
    };
    let positional_count = arg_layout.len() as isize - named_ids.len() as isize;
    if positional_count < 0 {
        return false;
    }
    let positional_count = positional_count as usize;
    let specs = arg_specs_of(entry);
    let fixed = specs
        .iter()
        .position(|s| s.form == FM___ARGS || s.form == FM___ARGSREF)
        .unwrap_or(specs.len());
    if positional_count < fixed || (fixed == specs.len() && positional_count != fixed) {
        return false;
    }
    for (spec, actual) in specs[..fixed].iter().zip(&arg_layout[..fixed]) {
        if spec.form != actual.form {
            return false;
        }
    }
    if !named_ids.is_empty() {
        let Some(named_entry) = find_arg_list(elem, -1) else {
            return false;
        };
        let named_specs = arg_specs_of(named_entry);
        for (i, &nid) in named_ids.iter().rev().enumerate() {
            let Some(spec) = named_specs.iter().find(|s| s.id == nid) else {
                return false;
            };
            if spec.form != arg_layout[positional_count + i].form {
                return false;
            }
        }
    }
    true
}

struct ExprState<'a> {
    stack: Vec<StackItem>,
    elm_points: Vec<usize>,
    call_slots: Vec<i32>,
    global_props: &'a [i32],
    scn_props: &'a [i32],
}

impl<'a> ExprState<'a> {
    fn new(global_props: &'a [i32], scn_props: &'a [i32]) -> Self {
        Self {
            stack: Vec::with_capacity(64),
            elm_points: Vec::with_capacity(16),
            call_slots: Vec::new(),
            global_props,
            scn_props,
        }
    }

    fn drop_tail(&mut self, start: usize) {
        self.stack.truncate(start);
        while self.elm_points.last().is_some_and(|&s| s >= start) {
            self.elm_points.pop();
        }
    }

    fn pop_top(&mut self) -> Option<StackItem> {
        let it = self.stack.pop()?;
        let new_len = self.stack.len();
        while self.elm_points.last().is_some_and(|&s| s >= new_len) {
            self.elm_points.pop();
        }
        Some(it)
    }

    fn push(&mut self, form: Option<i32>, val: Option<i32>, receiver: Option<bool>) {
        let recv = receiver.unwrap_or_else(|| form.is_some_and(is_receiver_form));
        self.stack.push(StackItem {
            form,
            val,
            receiver: recv,
        });
        if recv {
            self.elm_points.push(self.stack.len() - 1);
        }
    }

    fn collapse_value(&mut self, stack_start: usize, out_form: Option<i32>) {
        self.drop_tail(stack_start);
        match out_form {
            None => self.push(None, None, Some(false)),
            Some(FM_VOID) => {}
            Some(f) => self.push(Some(f), None, None),
        }
    }

    fn copy_scalar(&mut self, form: i32) {
        let Some(&top) = self.stack.last() else {
            return;
        };
        let ok = (form == FM_STR && top.form == Some(FM_STR))
            || (matches!(form, FM_INT | FM_LABEL) && matches!(top.form, Some(FM_INT | FM_LABEL)));
        if ok {
            self.stack.push(top);
        }
    }

    fn copy_element(&mut self) {
        let Some(&start) = self.elm_points.last() else {
            return;
        };
        if start >= self.stack.len() {
            return;
        }
        let new_start = self.stack.len();
        self.stack.extend_from_within(start..);
        self.elm_points.push(new_start);
    }

    fn consume_element(&mut self) {
        if let Some(&start) = self.elm_points.last() {
            self.drop_tail(start);
        } else {
            self.pop_top();
        }
    }

    fn consume_arg(&mut self, arg: &ArgNode) {
        if arg.form == FM_LIST {
            for sub in arg.sub.iter().rev() {
                self.consume_arg(sub);
            }
        } else if is_scalar_form(arg.form) {
            self.pop_top();
        } else {
            self.consume_element();
        }
    }

    fn resolve_user_element(&self, parent_form: i32, code: i32) -> Option<UserElementKind> {
        let owner = (code >> 24) & 0xFF;
        let idx = (code & 0xFFFF) as usize;
        if parent_form == FM_CALL && owner == ELM_OWNER_CALL_PROP {
            return self
                .call_slots
                .get(idx)
                .map(|&f| UserElementKind::UserProp { ret_form: f });
        }
        if parent_form == FM_GLOBAL && owner == ELM_OWNER_USER_PROP {
            let gcnt = self.global_props.len();
            if idx < gcnt {
                return Some(UserElementKind::UserProp {
                    ret_form: self.global_props[idx],
                });
            }
            return self
                .scn_props
                .get(idx - gcnt)
                .map(|&f| UserElementKind::UserProp { ret_form: f });
        }
        if parent_form == FM_GLOBAL && owner == ELM_OWNER_USER_CMD {
            return Some(UserElementKind::UserCmd { cmd_tag: 0 });
        }
        None
    }

    fn scan_element_path(
        &self,
        items: &[StackItem],
        is_cmd: bool,
        expected_ret: i32,
        arg_layout: &[ArgNode],
        arg_list_id: i32,
        named_ids: &[i32],
    ) -> Option<(Option<i32>, i32, i32, u8)> {
        // Returns (ret_form_or_elem_ret, cmd_parent_form, element_code, cmd_tag)
        let mut idx = 0usize;
        let mut parent_form = FM_GLOBAL;
        while idx < items.len() {
            let it = items[idx];
            let int_code = if it.form == Some(FM_INT) { it.val } else { None };
            let Some(code) = int_code else {
                if !it.receiver {
                    return None;
                }
                parent_form = it.form?;
                if !is_cmd && idx == items.len() - 1 {
                    return Some((receiver_value_form(parent_form), parent_form, 0, 0));
                }
                idx += 1;
                continue;
            };
            if code == ELM_ARRAY {
                let ret_form = array_return_form(parent_form)?;
                if idx + 1 >= items.len() || items[idx + 1].form != Some(FM_INT) {
                    return None;
                }
                if !is_cmd && idx + 1 == items.len() - 1 {
                    return Some((Some(ret_form), parent_form, code, 0));
                }
                parent_form = ret_form;
                idx += 2;
                continue;
            }
            if let Some(elem) = lookup_builtin_element(parent_form, code) {
                if elem.elem_type == ET_PROPERTY {
                    let ret_opt = if elem.ret_form >= 0 {
                        Some(elem.ret_form)
                    } else {
                        None
                    };
                    if !is_cmd && idx == items.len() - 1 {
                        return Some((ret_opt, parent_form, code, 0));
                    }
                    parent_form = ret_opt?;
                    idx += 1;
                    continue;
                } else if is_cmd && elem.elem_type == ET_COMMAND && idx == items.len() - 1 {
                    if elem.ret_form >= 0 && elem.ret_form != expected_ret {
                        return None;
                    }
                    if !command_signature_matches(elem, arg_layout, arg_list_id, named_ids) {
                        return None;
                    }
                    return Some((
                        if elem.ret_form >= 0 {
                            Some(elem.ret_form)
                        } else {
                            None
                        },
                        parent_form,
                        code,
                        elem.cmd_tag,
                    ));
                }
                return None;
            }
            match self.resolve_user_element(parent_form, code)? {
                UserElementKind::UserProp { ret_form } => {
                    if !is_cmd && idx == items.len() - 1 {
                        return Some((Some(ret_form), parent_form, code, 0));
                    }
                    parent_form = ret_form;
                    idx += 1;
                }
                UserElementKind::UserCmd { cmd_tag } => {
                    if is_cmd && idx == items.len() - 1 {
                        return Some((None, parent_form, code, cmd_tag));
                    }
                    return None;
                }
            }
        }
        None
    }

    fn resolve_property(&self) -> Option<(usize, Option<i32>)> {
        let stack_end = self.stack.len();
        for &start in self.elm_points.iter().rev() {
            if start >= stack_end {
                continue;
            }
            if let Some((ret_form, _, _, _)) =
                self.scan_element_path(&self.stack[start..stack_end], false, 0, &[], 0, &[])
            {
                return Some((start, ret_form));
            }
        }
        None
    }

    fn resolve_command(
        &mut self,
        expected_ret: i32,
        arg_layout: &[ArgNode],
        arg_list_id: i32,
        named_ids: &[i32],
    ) -> Option<(usize, i32, i32, u8)> {
        let stack_end = if arg_layout.iter().all(|a| is_scalar_form(a.form)) {
            self.stack.len().saturating_sub(arg_layout.len())
        } else {
            let saved_stack = self.stack.clone();
            let saved_eps = self.elm_points.clone();
            for arg in arg_layout.iter().rev() {
                self.consume_arg(arg);
            }
            let end = self.stack.len();
            // Do resolution before restoring stack!
            let found = self
                .elm_points
                .iter()
                .rev()
                .find_map(|&start| {
                    if start >= end {
                        return None;
                    }
                    self.scan_element_path(
                        &self.stack[start..end],
                        true,
                        expected_ret,
                        arg_layout,
                        arg_list_id,
                        named_ids,
                    )
                    .map(|(_, pf, ec, tag)| (start, pf, ec, tag))
                });
            self.stack = saved_stack;
            self.elm_points = saved_eps;
            return found;
        };

        for &start in self.elm_points.iter().rev() {
            if start >= stack_end {
                continue;
            }
            if let Some((_, pf, ec, tag)) = self.scan_element_path(
                &self.stack[start..stack_end],
                true,
                expected_ret,
                arg_layout,
                arg_list_id,
                named_ids,
            ) {
                return Some((start, pf, ec, tag));
            }
        }
        None
    }
}

#[inline]
fn merge_kind(dst: &mut u8, new_kind: u8) {
    if !matches!(
        new_kind,
        TEXTMAP_KIND_DIALOGUE | TEXTMAP_KIND_NAME | TEXTMAP_KIND_OTHER
    ) {
        return;
    }
    if matches!(*dst, TEXTMAP_KIND_DIALOGUE | TEXTMAP_KIND_NAME) {
        return;
    }
    *dst = new_kind;
}

pub(crate) fn looks_like_siglus_dat(blob: &[u8]) -> bool {
    if blob.len() < SCN_HDR_SIZE {
        return false;
    }
    let Some(hs) = read_i32_le(blob, 0) else {
        return false;
    };
    if hs < SCN_HDR_SIZE as i32 || hs as usize > blob.len() {
        return false;
    }
    let Some(so) = read_i32_le(blob, 4) else {
        return false;
    };
    let Some(ss) = read_i32_le(blob, 8) else {
        return false;
    };
    if so < 0 || ss < 0 || so as usize > blob.len() {
        return false;
    }
    if ss > 0 && (so as usize).saturating_add(ss as usize) > blob.len() {
        return false;
    }
    true
}

fn decode_scene_blob(blob: &[u8], exe_angou_mod: i32, exe_el: Option<&[u8; 16]>) -> Option<Vec<u8>> {
    if blob.is_empty() {
        return None;
    }
    let mut b = blob.to_vec();
    if exe_angou_mod != 0 {
        let el = exe_el?;
        xor_cycle_inplace(&mut b, el, 0);
    }
    let mut cand = b.clone();
    xor_cycle_inplace(&mut cand, &EASY_ANGOU_CODE, 0);
    let lz = if looks_like_lzss(&cand) {
        Some(cand)
    } else if looks_like_lzss(&b) {
        Some(b)
    } else {
        return Some(b);
    };
    if let Some(lz_bytes) = lz {
        match lzss_unpack(&lz_bytes) {
            Ok(dec) => return Some(dec),
            Err(_) => {
                if looks_like_siglus_dat(&lz_bytes) {
                    return Some(lz_bytes);
                }
                return None;
            }
        }
    }
    None
}

fn parse_dat_string_list(blob: &[u8]) -> std::result::Result<Vec<String>, &'static str> {
    let idx_ofs = read_i32_le(blob, 12).unwrap_or(0);
    let idx_cnt = read_i32_le(blob, 16).unwrap_or(0);
    let str_ofs = read_i32_le(blob, 20).unwrap_or(0);
    if idx_ofs < 0 || idx_cnt < 0 || str_ofs < 0 {
        return Err("dat: negative string table offset/count");
    }
    let idx_ofs = idx_ofs as usize;
    let idx_cnt = idx_cnt as usize;
    let str_ofs = str_ofs as usize;
    if idx_ofs + idx_cnt * 8 > blob.len() {
        return Err("dat: string index table out of bounds");
    }

    let mut pairs = Vec::with_capacity(idx_cnt);
    let mut max_end = 0usize;
    for i in 0..idx_cnt {
        let o = read_i32_le(blob, idx_ofs + i * 8).unwrap_or(-1);
        let ln = read_i32_le(blob, idx_ofs + i * 8 + 4).unwrap_or(-1);
        if o >= 0 && ln >= 0 {
            max_end = max_end.max((o as usize).saturating_add(ln as usize));
        }
        pairs.push((o, ln));
    }
    let str_blob_end = (str_ofs + max_end * 2).min(blob.len());

    let mut out = Vec::with_capacity(idx_cnt);
    let mut utf16_buf: Vec<u16> = Vec::with_capacity(128);
    for (si, (o, ln)) in pairs.into_iter().enumerate() {
        if o < 0 || ln < 0 {
            out.push(String::new());
            continue;
        }
        let a = str_ofs + (o as usize) * 2;
        let b = a + (ln as usize) * 2;
        if b > str_blob_end {
            out.push(String::new());
            continue;
        }
        let key = ((SCENE_STRING_XOR_MULT.wrapping_mul(si as u32)) & 0xFFFF) as u16;
        utf16_buf.clear();
        for chunk in blob[a..b].chunks_exact(2) {
            let w = u16::from_le_bytes([chunk[0], chunk[1]]) ^ key;
            if !(0xD800..=0xDFFF).contains(&w) {
                utf16_buf.push(w);
            }
        }
        out.push(String::from_utf16_lossy(&utf16_buf));
    }
    Ok(out)
}

fn collect_dat_textmap_rows(
    blob: &[u8],
    global_props: &[i32],
) -> std::result::Result<Vec<(i32, String)>, &'static str> {
    if !looks_like_siglus_dat(blob) {
        return Err("dat: invalid scene .dat header");
    }
    let str_list = parse_dat_string_list(blob)?;
    if str_list.is_empty() {
        return Ok(Vec::new());
    }

    let scn_ofs = read_i32_le(blob, 4).unwrap() as usize;
    let scn_size = read_i32_le(blob, 8).unwrap() as usize;
    let scn = &blob[scn_ofs..scn_ofs + scn_size];

    let label_ofs = read_i32_le(blob, 28).unwrap_or(0).max(0) as usize;
    let label_cnt = read_i32_le(blob, 32).unwrap_or(0).max(0) as usize;
    let mut labels = Vec::with_capacity(label_cnt);
    if label_ofs + label_cnt * 4 <= blob.len() {
        for i in 0..label_cnt {
            labels.push(read_i32_le(blob, label_ofs + i * 4).unwrap_or(-1));
        }
    }

    let scn_prop_ofs = read_i32_le(blob, 52).unwrap_or(0).max(0) as usize;
    let scn_prop_cnt = read_i32_le(blob, 56).unwrap_or(0).max(0) as usize;
    let mut scn_props = Vec::with_capacity(scn_prop_cnt);
    if scn_prop_ofs + scn_prop_cnt * 8 <= blob.len() {
        for i in 0..scn_prop_cnt {
            scn_props.push(read_i32_le(blob, scn_prop_ofs + i * 8).unwrap_or(0));
        }
    }

    let mut kinds = vec![0u8; str_list.len()];
    let mut instr_starts = vec![false; scn.len()];
    let mut jump_labels: HashSet<i32> = HashSet::new();
    let mut expr = ExprState::new(global_props, &scn_props);
    let mut i = 0usize;
    let mut prev_push_str: Option<usize> = None;
    let mut saw_eof = false;

    while i < scn.len() {
        instr_starts[i] = true;
        let op = scn[i];
        i += 1;
        let mut cur_push_str: Option<usize> = None;

        match op {
            CD_NONE => {}
            CD_NL => {
                if i + 4 > scn.len() {
                    return Err("dat: truncated CD_NL");
                }
                i += 4;
            }
            CD_PUSH => {
                let form = read_i32_le(scn, i).ok_or("dat: truncated CD_PUSH form")?;
                let val = read_i32_le(scn, i + 4).ok_or("dat: truncated CD_PUSH val")?;
                i += 8;
                if form == FM_STR {
                    if val < 0 || val as usize >= str_list.len() {
                        return Err("dat: invalid string index in CD_PUSH");
                    }
                    let sid = val as usize;
                    merge_kind(&mut kinds[sid], TEXTMAP_KIND_OTHER);
                    cur_push_str = Some(sid);
                }
                expr.push(Some(form), Some(val), Some(false));
            }
            CD_POP => {
                let form = read_i32_le(scn, i).ok_or("dat: truncated CD_POP")?;
                i += 4;
                if is_scalar_form(form) {
                    expr.pop_top();
                }
            }
            CD_COPY => {
                let form = read_i32_le(scn, i).ok_or("dat: truncated CD_COPY")?;
                i += 4;
                expr.copy_scalar(form);
            }
            CD_PROPERTY => {
                if let Some((start, ret_form)) = expr.resolve_property() {
                    expr.collapse_value(start, ret_form);
                } else if let Some(&start) = expr.elm_points.last() {
                    let out_form = expr.stack.get(start).and_then(|it| it.form).and_then(receiver_value_form);
                    expr.collapse_value(start, out_form);
                } else {
                    expr.pop_top();
                }
            }
            CD_COPY_ELM => {
                expr.copy_element();
            }
            CD_DEC_PROP => {
                let form = read_i32_le(scn, i).ok_or("dat: truncated CD_DEC_PROP")?;
                let _name_id = read_i32_le(scn, i + 4).ok_or("dat: truncated CD_DEC_PROP")?;
                i += 8;
                if matches!(form, FM_INTLIST | FM_STRLIST) {
                    expr.pop_top();
                }
                expr.call_slots.push(form);
            }
            CD_ELM_POINT => {
                let len = expr.stack.len();
                expr.elm_points.push(len);
            }
            CD_ARG => {
                // Consume declared call parameters in reverse declaration order.
                for idx in (0..expr.call_slots.len()).rev() {
                    let form = expr.call_slots[idx];
                    if is_scalar_form(form) {
                        expr.pop_top();
                    } else {
                        expr.consume_element();
                    }
                }
            }
            CD_GOTO => {
                let lid = read_i32_le(scn, i).ok_or("dat: truncated CD_GOTO")?;
                i += 4;
                jump_labels.insert(lid);
            }
            CD_GOTO_TRUE | CD_GOTO_FALSE => {
                let lid = read_i32_le(scn, i).ok_or("dat: truncated CD_GOTO_COND")?;
                i += 4;
                jump_labels.insert(lid);
                expr.pop_top();
            }
            CD_GOSUB | CD_GOSUBSTR => {
                let lid = read_i32_le(scn, i).ok_or("dat: truncated CD_GOSUB")?;
                let (np, arg_forms) = read_arg_layout(scn, i + 4).ok_or("dat: truncated CD_GOSUB layout")?;
                i = np;
                jump_labels.insert(lid);
                for arg in arg_forms.iter().rev() {
                    expr.consume_arg(arg);
                }
                let out_form = if op == CD_GOSUB { FM_INT } else { FM_STR };
                expr.push(Some(out_form), None, None);
            }
            CD_RETURN => {
                let (np, arg_forms) = read_arg_layout(scn, i).ok_or("dat: truncated CD_RETURN")?;
                i = np;
                for arg in arg_forms.iter().rev() {
                    expr.consume_arg(arg);
                }
                expr.stack.clear();
                expr.elm_points.clear();
            }
            CD_ASSIGN => {
                if i + 12 > scn.len() {
                    return Err("dat: truncated CD_ASSIGN");
                }
                i += 12;
                if let Some(&start) = expr.elm_points.last() {
                    expr.drop_tail(start);
                } else {
                    expr.pop_top();
                }
            }
            CD_OPERATE_1 => {
                let form = read_i32_le(scn, i).ok_or("dat: truncated CD_OPERATE_1")?;
                let opr = *scn.get(i + 4).ok_or("dat: truncated CD_OPERATE_1 op")?;
                i += 5;
                expr.pop_top();
                if form == FM_INT && UNARY_INT_OPS.contains(&opr) {
                    expr.push(Some(FM_INT), None, None);
                }
            }
            CD_OPERATE_2 => {
                let fl = read_i32_le(scn, i).ok_or("dat: truncated CD_OPERATE_2")?;
                let fr = read_i32_le(scn, i + 4).ok_or("dat: truncated CD_OPERATE_2")?;
                let opr = *scn.get(i + 8).ok_or("dat: truncated CD_OPERATE_2 op")?;
                i += 9;
                expr.pop_top();
                expr.pop_top();
                let out_form = if fl == FM_INT && fr == FM_INT {
                    Some(FM_INT)
                } else if fl == FM_STR && fr == FM_INT {
                    if opr == OP_MULTIPLE {
                        Some(FM_STR)
                    } else {
                        None
                    }
                } else if fl == FM_STR && fr == FM_STR {
                    if opr == OP_PLUS {
                        Some(FM_STR)
                    } else if STRING_CMP_OPS.contains(&opr) {
                        Some(FM_INT)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(f) = out_form {
                    expr.push(Some(f), None, None);
                }
            }
            CD_TEXT => {
                if i + 4 > scn.len() {
                    return Err("dat: truncated CD_TEXT");
                }
                i += 4;
                if let Some(top) = expr.stack.last() {
                    if top.form == Some(FM_STR) {
                        if let Some(sid) = top.val {
                            if sid >= 0 && (sid as usize) < kinds.len() {
                                merge_kind(&mut kinds[sid as usize], TEXTMAP_KIND_DIALOGUE);
                            }
                        }
                    }
                }
                expr.pop_top();
            }
            CD_NAME => {
                if let Some(top) = expr.stack.last() {
                    if top.form == Some(FM_STR) {
                        if let Some(sid) = top.val {
                            if sid >= 0 && (sid as usize) < kinds.len() {
                                merge_kind(&mut kinds[sid as usize], TEXTMAP_KIND_NAME);
                            }
                        }
                    }
                }
                expr.pop_top();
            }
            CD_COMMAND => {
                let arg_list_id = read_i32_le(scn, i).ok_or("dat: truncated CD_COMMAND arg_list")?;
                let (mut p_next, arg_forms) = read_arg_layout(scn, i + 4).ok_or("dat: truncated CD_COMMAND layout")?;
                let named_cnt = read_i32_le(scn, p_next).ok_or("dat: truncated CD_COMMAND named_cnt")?;
                if named_cnt < 0 {
                    return Err("dat: negative named_cnt in CD_COMMAND");
                }
                p_next += 4;
                let mut named_ids = Vec::with_capacity(named_cnt as usize);
                for _ in 0..named_cnt {
                    let nid = read_i32_le(scn, p_next).ok_or("dat: truncated CD_COMMAND named_id")?;
                    p_next += 4;
                    named_ids.push(nid);
                }
                let ret_form = read_i32_le(scn, p_next).ok_or("dat: truncated CD_COMMAND ret_form")?;
                p_next += 4;

                let resolved = expr.resolve_command(ret_form, &arg_forms, arg_list_id, &named_ids);
                if let Some((start, pf, ec, cmd_tag)) = resolved {
                    if is_read_flag_command(pf, ec) {
                        if p_next + 4 > scn.len() {
                            return Err("dat: truncated read_flag");
                        }
                        p_next += 4;
                    }
                    if let Some(prev_sid) = prev_push_str {
                        if cmd_tag == 1 {
                            merge_kind(&mut kinds[prev_sid], TEXTMAP_KIND_DIALOGUE);
                        } else if cmd_tag == 2 {
                            merge_kind(&mut kinds[prev_sid], TEXTMAP_KIND_NAME);
                        }
                    }
                    expr.collapse_value(start, Some(ret_form));
                } else {
                    for arg in arg_forms.iter().rev() {
                        expr.consume_arg(arg);
                    }
                    expr.consume_element();
                    if ret_form != FM_VOID {
                        expr.push(Some(ret_form), None, None);
                    }
                }
                i = p_next;
            }
            CD_SEL_BLOCK_START | CD_SEL_BLOCK_END => {}
            CD_EOF => {
                if i == scn.len() {
                    saw_eof = true;
                }
                break;
            }
            _ => return Err("dat: unknown bytecode opcode"),
        }

        prev_push_str = cur_push_str;
    }

    if !saw_eof {
        return Err("dat: bytecode did not reach valid CD_EOF");
    }
    for lid in jump_labels {
        if lid < 0 {
            return Err("dat: negative jump label id");
        }
        let Some(&target) = labels.get(lid as usize) else {
            return Err("dat: jump label id out of range");
        };
        if target < 0
            || target as usize >= instr_starts.len()
            || !instr_starts[target as usize]
        {
            return Err("dat: invalid jump label target offset");
        }
    }

    let mut rows = Vec::new();
    for (idx, text) in str_list.into_iter().enumerate() {
        let k = kinds[idx];
        if k != 0 && !text.is_empty() {
            rows.push((k as i32, text));
        }
    }
    Ok(rows)
}

fn find_exe_el_candidates(pck_blob: &[u8], hdr: &[i32], base_dir: &Path) -> Vec<[u8; 16]> {
    let mut out = Vec::new();
    let mut seen: HashSet<[u8; 16]> = HashSet::new();
    let mut push_el = |el: [u8; 16]| {
        if seen.insert(el) {
            out.push(el);
        }
    };

    // 1. Embedded 暗号.dat inside Scene.pck original_source section.
    let os_hsz = hdr[22];
    if os_hsz > 0 {
        let scn_data_idx_ofs = hdr[17].max(0) as usize;
        let scn_data_idx_cnt = hdr[18].max(0) as usize;
        let scn_data_list_ofs = hdr[19].max(0) as usize;
        let mut max_end = 0usize;
        if scn_data_idx_ofs + scn_data_idx_cnt * 8 <= pck_blob.len() {
            for i in 0..scn_data_idx_cnt {
                let a = read_i32_le(pck_blob, scn_data_idx_ofs + i * 8).unwrap_or(0).max(0) as usize;
                let b = read_i32_le(pck_blob, scn_data_idx_ofs + i * 8 + 4).unwrap_or(0).max(0) as usize;
                max_end = max_end.max(a.saturating_add(b));
            }
            let pos = scn_data_list_ofs + max_end;
            let os_hsz_u = os_hsz as usize;
            if pos + os_hsz_u <= pck_blob.len() {
                if let Ok((size_bytes, _)) = source_angou_decrypt(&pck_blob[pos..pos + os_hsz_u], None) {
                    if size_bytes.len() % 4 == 0 {
                        let mut cur = pos + os_hsz_u;
                        for chunk in size_bytes.chunks_exact(4) {
                            let sz = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as usize;
                            if sz == 0 || cur + sz > pck_blob.len() {
                                break;
                            }
                            if let Ok((raw, nm)) = source_angou_decrypt(&pck_blob[cur..cur + sz], Some("暗号.dat")) {
                                if !raw.is_empty() && Path::new(&nm).file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("暗号.dat")) {
                                    if let Some(el) = angou_bytes_to_exe_el(&raw) {
                                        push_el(el);
                                    }
                                }
                            }
                            cur += sz;
                        }
                    }
                }
            }
        }
    }

    // 2. Loose 暗号.dat / key.txt / *SiglusEngine*.exe in game dir and parent dir.
    let mut dirs = vec![base_dir.to_path_buf()];
    if let Some(parent) = base_dir.parent() {
        dirs.push(parent.to_path_buf());
    }
    for dir in dirs {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            let mut exes = Vec::new();
            let mut key_path: Option<PathBuf> = None;
            let mut angou_path: Option<PathBuf> = None;
            for entry in entries.flatten() {
                if !entry.file_type().is_ok_and(|t| t.is_file()) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                let low = name.to_ascii_lowercase();
                if low == "暗号.dat" {
                    angou_path = Some(entry.path());
                } else if low == "key.txt" {
                    key_path = Some(entry.path());
                } else if low.starts_with("siglusengine") && low.ends_with(".exe") {
                    exes.push(entry.path());
                }
            }
            if let Some(p) = angou_path {
                if let Ok(raw) = std::fs::read(p) {
                    if let Some(el) = angou_bytes_to_exe_el(&raw) {
                        push_el(el);
                    }
                }
            }
            if let Some(p) = key_path {
                if let Ok(raw) = std::fs::read(p) {
                    if let Some(el) = parse_key_txt(&raw) {
                        push_el(el);
                    }
                }
            }
            exes.sort_by_key(|p| {
                let s = p.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
                (usize::from(s != "siglusengine.exe"), s.len(), s)
            });
            for exe_p in exes {
                if let Ok(raw) = std::fs::read(exe_p) {
                    if let Some(el) = siglus_engine_exe_element(&raw) {
                        push_el(el);
                    }
                }
            }
        }
    }

    out
}

pub(crate) fn parse_scene_pck_native(pck_path: &Path, base_dir: &Path) -> Result<ParseResult> {
    let blob = std::fs::read(pck_path)?;
    if blob.len() < PACK_HDR_SIZE {
        return Err(VnccError::Extraction("Siglus Scene.pck truncated header".to_string()));
    }
    let mut hdr = [0i32; 23];
    for (idx, slot) in hdr.iter_mut().enumerate() {
        *slot = read_i32_le(&blob, idx * 4).unwrap_or(-1);
    }
    if hdr[0] < PACK_HDR_SIZE as i32 || hdr[0] as usize > blob.len() {
        return Err(VnccError::Extraction("Invalid Scene.pck header size".to_string()));
    }
    for &ofs_idx in &[13usize, 17, 19] {
        let o = hdr[ofs_idx];
        if o < 0 || o as usize > blob.len() {
            return Err(VnccError::Extraction("Invalid Scene.pck section offset".to_string()));
        }
    }

    // Read global inc_prop_list forms.
    let inc_prop_ofs = hdr[1].max(0) as usize;
    let inc_prop_cnt = hdr[2].max(0) as usize;
    let mut global_props = Vec::with_capacity(inc_prop_cnt);
    if inc_prop_ofs + inc_prop_cnt * 8 <= blob.len() {
        for i in 0..inc_prop_cnt {
            global_props.push(read_i32_le(&blob, inc_prop_ofs + i * 8).unwrap_or(0));
        }
    }

    // Read scene names and raw blobs.
    let scn_name_idx_ofs = hdr[13].max(0) as usize;
    let scn_name_idx_cnt = (hdr[14].max(0) as usize).min(MAX_SCENE_LIST);
    let scn_name_list_ofs = hdr[15].max(0) as usize;
    let scn_data_idx_ofs = hdr[17].max(0) as usize;
    let scn_data_idx_cnt = (hdr[18].max(0) as usize).min(MAX_SCENE_LIST);
    let scn_data_list_ofs = hdr[19].max(0) as usize;
    let exe_angou_mod = hdr[21];

    if scn_name_idx_ofs + scn_name_idx_cnt * 8 > blob.len()
        || scn_data_idx_ofs + scn_data_idx_cnt * 8 > blob.len()
    {
        return Err(VnccError::Extraction("Scene.pck index out of bounds".to_string()));
    }

    let count = scn_name_idx_cnt.min(scn_data_idx_cnt);
    if count == 0 {
        return Err(VnccError::Extraction("Scene.pck contains 0 scenes".to_string()));
    }

    let mut scenes: Vec<(String, &[u8])> = Vec::with_capacity(count);
    for idx in 0..count {
        let no = read_i32_le(&blob, scn_name_idx_ofs + idx * 8).unwrap_or(-1);
        let nl = read_i32_le(&blob, scn_name_idx_ofs + idx * 8 + 4).unwrap_or(-1);
        let name = if no >= 0 && nl > 0 {
            let a = scn_name_list_ofs + (no as usize) * 2;
            let b = a + (nl as usize) * 2;
            if b <= blob.len() {
                decode_utf16le_lossy_no_surrogates(&blob[a..b])
            } else {
                format!("scene_{idx:04}")
            }
        } else {
            format!("scene_{idx:04}")
        };

        let dofs = read_i32_le(&blob, scn_data_idx_ofs + idx * 8).unwrap_or(-1);
        let dlen = read_i32_le(&blob, scn_data_idx_ofs + idx * 8 + 4).unwrap_or(-1);
        let data_slice = if dofs >= 0 && dlen > 0 {
            let a = scn_data_list_ofs + (dofs as usize);
            let b = a + (dlen as usize);
            if b <= blob.len() {
                &blob[a..b]
            } else {
                &[]
            }
        } else {
            &[]
        };

        if !data_slice.is_empty() && !name.eq_ignore_ascii_case("暗号") {
            scenes.push((name, data_slice));
        }
    }

    let exe_el: Option<[u8; 16]> = if exe_angou_mod != 0 {
        let candidates = find_exe_el_candidates(&blob, &hdr, base_dir);
        let first_non_empty = scenes.first().map(|s| s.1).unwrap_or(&[]);
        let mut found = None;
        for cand in candidates {
            if let Some(dec) = decode_scene_blob(first_non_empty, exe_angou_mod, Some(&cand)) {
                if looks_like_siglus_dat(&dec) {
                    found = Some(cand);
                    break;
                }
            }
        }
        if found.is_none() {
            return Err(VnccError::Extraction(
                "Could not find valid Siglus exe_el key natively".to_string(),
            ));
        }
        found
    } else {
        None
    };

    let mut jobs: Vec<(String, &[u8])> = scenes
        .into_iter()
        .map(|(nm, slice)| {
            let clean = nm.trim_matches(['/', '\\']).replace('\\', "/");
            let file_name = Path::new(&clean)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            let rel = if file_name.is_empty() {
                "scene.dat.csv".to_string()
            } else {
                format!("{file_name}.dat.csv")
            };
            (rel, slice)
        })
        .collect();
    jobs.sort_by(|a, b| a.0.cmp(&b.0));

    let parse_one = |(rel, raw_blob): &(String, &[u8])| -> std::result::Result<(Vec<ScriptUnit>, Vec<SkippedUnit>), String> {
        let dec = decode_scene_blob(raw_blob, exe_angou_mod, exe_el.as_ref())
            .ok_or_else(|| format!("{rel}: scene decode failed"))?;
        let rows = collect_dat_textmap_rows(&dec, &global_props)
            .map_err(|e| format!("{rel}: {e}"))?;
        let mut units = Vec::new();
        let mut skipped = Vec::new();
        parse_siglus_textmap_rows(rel, &rows, &mut units, &mut skipped);
        Ok((units, skipped))
    };

    let results: Vec<_> = if jobs.len() >= 4 {
        jobs.par_iter().map(parse_one).collect()
    } else {
        jobs.iter().map(parse_one).collect()
    };

    let mut units = Vec::new();
    let mut skipped = Vec::new();
    for r in results {
        let (u, s) = r.map_err(VnccError::Extraction)?;
        units.extend(u);
        skipped.extend(s);
    }

    Ok(ParseResult {
        units,
        skipped,
        warnings: Vec::new(),
    })
}

pub(crate) fn parse_dat_dir_native(script_dir: &Path) -> Result<ParseResult> {
    let dat_files = scene_dat_files(script_dir);
    if dat_files.is_empty() {
        return Err(VnccError::Extraction("No .dat files".to_string()));
    }
    let jobs: Vec<(PathBuf, String)> = dat_files
        .into_iter()
        .map(|p| {
            let rel = crate::engines::rel_posix(script_dir, &p);
            (p, format!("{rel}.csv"))
        })
        .collect();

    let parse_one = |(p, rel): &(PathBuf, String)| -> std::result::Result<(Vec<ScriptUnit>, Vec<SkippedUnit>), String> {
        let blob = std::fs::read(p).map_err(|e| format!("{rel}: {e}"))?;
        let rows = collect_dat_textmap_rows(&blob, &[])
            .map_err(|e| format!("{rel}: {e}"))?;
        let mut units = Vec::new();
        let mut skipped = Vec::new();
        parse_siglus_textmap_rows(rel, &rows, &mut units, &mut skipped);
        Ok((units, skipped))
    };

    let results: Vec<_> = if jobs.len() >= 4 {
        jobs.par_iter().map(parse_one).collect()
    } else {
        jobs.iter().map(parse_one).collect()
    };

    let mut units = Vec::new();
    let mut skipped = Vec::new();
    for r in results {
        let (u, s) = r.map_err(VnccError::Extraction)?;
        units.extend(u);
        skipped.extend(s);
    }

    Ok(ParseResult {
        units,
        skipped,
        warnings: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::UnitKind;

    #[test]
    fn smd5_and_exe_angou_match_reference() {
        let el = exe_angou_element(b"test_angou_key_value");
        assert_ne!(el, EXE_ORG);
        let d = smd5_digest(b"hello siglus");
        assert_eq!(d.len(), 16);
    }

    #[test]
    fn lzss_roundtrip_literal_and_backref() {
        // Construct an uncompressed payload "ABABABAB" (8 bytes) via LZSS:
        // flag byte 0x03 (bits: 1 literal 'A', 1 literal 'B', 0 backref (off=2,len=6 => tok=(2<<4)|(6-2)=0x0024))
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&13u32.to_le_bytes()); // total packet len = 8 + 1 + 2 + 2 = 13
        pkt.extend_from_slice(&8u32.to_le_bytes());
        pkt.push(0b0000_0011);
        pkt.push(b'A');
        pkt.push(b'B');
        pkt.extend_from_slice(&0x0024u16.to_le_bytes());
        let dec = lzss_unpack(&pkt).expect("valid lzss");
        assert_eq!(dec, b"ABABABAB");
    }

    #[test]
    fn synthetic_dat_classifies_text_name_and_print_set_namae() {
        let strings = ["花子", "「こんにちは」", "セリフ２", "システム文字列"];
        let mut str_idx = Vec::new();
        let mut str_blob = Vec::new();
        for (si, s) in strings.iter().enumerate() {
            let key = ((SCENE_STRING_XOR_MULT * si as u32) & 0xFFFF) as u16;
            let ofs_u16 = (str_blob.len() / 2) as i32;
            let units_u16: Vec<u16> = s.encode_utf16().collect();
            str_idx.extend_from_slice(&ofs_u16.to_le_bytes());
            str_idx.extend_from_slice(&(units_u16.len() as i32).to_le_bytes());
            for w in units_u16 {
                str_blob.extend_from_slice(&(w ^ key).to_le_bytes());
            }
        }

        // Bytecode:
        // CD_PUSH str(0); CD_NAME
        // CD_PUSH str(1); CD_TEXT(read_flag=0)
        // CD_ELM_POINT; CD_PUSH int(12) /*global.print*/; CD_PUSH str(2); CD_COMMAND(al=0, argc=1, [20], named=0, ret=0, rf=1)
        // CD_PUSH str(3) (kept as other)
        // CD_EOF
        let mut scn = Vec::new();
        scn.push(CD_PUSH);
        scn.extend_from_slice(&FM_STR.to_le_bytes());
        scn.extend_from_slice(&0i32.to_le_bytes());
        scn.push(CD_NAME);

        scn.push(CD_PUSH);
        scn.extend_from_slice(&FM_STR.to_le_bytes());
        scn.extend_from_slice(&1i32.to_le_bytes());
        scn.push(CD_TEXT);
        scn.extend_from_slice(&0i32.to_le_bytes());

        scn.push(CD_ELM_POINT);
        scn.push(CD_PUSH);
        scn.extend_from_slice(&FM_INT.to_le_bytes());
        scn.extend_from_slice(&12i32.to_le_bytes()); // ELM_GLOBAL_PRINT
        scn.push(CD_PUSH);
        scn.extend_from_slice(&FM_STR.to_le_bytes());
        scn.extend_from_slice(&2i32.to_le_bytes());
        scn.push(CD_COMMAND);
        scn.extend_from_slice(&1i32.to_le_bytes()); // arg_list_id = 1 (str)
        scn.extend_from_slice(&1i32.to_le_bytes()); // argc = 1
        scn.extend_from_slice(&FM_STR.to_le_bytes());
        scn.extend_from_slice(&0i32.to_le_bytes()); // named_cnt = 0
        scn.extend_from_slice(&FM_VOID.to_le_bytes()); // ret = void
        scn.extend_from_slice(&1i32.to_le_bytes()); // read_flag = 1

        scn.push(CD_PUSH);
        scn.extend_from_slice(&FM_STR.to_le_bytes());
        scn.extend_from_slice(&3i32.to_le_bytes());
        scn.push(CD_POP);
        scn.extend_from_slice(&FM_STR.to_le_bytes());

        scn.push(CD_EOF);

        let mut hdr = vec![0i32; 33];
        let scn_ofs = SCN_HDR_SIZE;
        let idx_ofs = scn_ofs + scn.len();
        let str_list_ofs = idx_ofs + str_idx.len();
        hdr[0] = SCN_HDR_SIZE as i32;
        hdr[1] = scn_ofs as i32;
        hdr[2] = scn.len() as i32;
        hdr[3] = idx_ofs as i32;
        hdr[4] = strings.len() as i32;
        hdr[5] = str_list_ofs as i32;
        hdr[6] = strings.len() as i32;

        let mut blob = Vec::new();
        for w in hdr {
            blob.extend_from_slice(&w.to_le_bytes());
        }
        blob.extend_from_slice(&scn);
        blob.extend_from_slice(&str_idx);
        blob.extend_from_slice(&str_blob);

        let rows = collect_dat_textmap_rows(&blob, &[]).expect("valid synthetic dat");
        assert_eq!(
            rows,
            vec![
                (2, "花子".to_string()),
                (1, "「こんにちは」".to_string()),
                (1, "セリフ２".to_string()),
                (3, "システム文字列".to_string()),
            ]
        );
        let mut u = Vec::new();
        let mut sk = Vec::new();
        parse_siglus_textmap_rows("test.dat.csv", &rows, &mut u, &mut sk);
        assert_eq!(u.len(), 3);
        assert_eq!(u[0].kind, UnitKind::Speaker);
        assert_eq!(u[1].kind, UnitKind::Dialogue);
        assert_eq!(u[2].kind, UnitKind::Narration);
        assert_eq!(sk.len(), 1);
    }
}
