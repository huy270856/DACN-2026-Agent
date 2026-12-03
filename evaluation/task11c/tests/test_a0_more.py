"""Second batch of hand-written pseudocode: harder forms and functions without any label."""
import sys
from pathlib import Path

import pytest

sys.path[:0] = [str(Path(__file__).parents[1] / 'arms'), str(Path(__file__).parent)]
import a0_rules as a0  # noqa: E402
from test_a0 import view  # noqa: E402

C = {}
C['xor_key', 'DATA_DECODE'] = r'''void FUN_1(longlong param_1,ulonglong param_2,longlong param_3,ulonglong param_4)
{
  uVar1 = 0;
  if (param_2 != 0) {
    do {
      *(byte *)(param_1 + uVar1) = *(byte *)(param_1 + uVar1) ^ *(byte *)(param_3 + uVar1 % param_4);
      uVar1 = uVar1 + 1;
    } while (param_2 != uVar1);
  }
  return;
}'''
C['xtea', 'DATA_DECODE'] = r'''void FUN_1(uint *param_1,longlong param_2)
{
  uVar1 = *param_1;
  uVar2 = param_1[1];
  uVar3 = 0xc6ef3720;
  do {
    uVar2 = uVar2 - ((uVar1 << 4 ^ uVar1 >> 5) + uVar1 ^ *(int *)(param_2 + (ulonglong)(uVar3 >> 0xb & 3) * 4) + uVar3);
    uVar3 = uVar3 + 0x61c88647;
    uVar1 = uVar1 - ((uVar2 << 4 ^ uVar2 >> 5) + uVar2 ^ *(int *)(param_2 + (ulonglong)(uVar3 & 3) * 4) + uVar3);
  } while (uVar3 != 0);
  *param_1 = uVar1;
  param_1[1] = uVar2;
  return;
}'''
C['cobs', 'DATA_DECODE'] = r'''longlong FUN_1(byte *param_1,longlong param_2,byte *param_3)
{
  uVar1 = 0;
  lVar2 = 0;
  while (uVar1 < param_2) {
    bVar3 = param_1[uVar1];
    uVar1 = uVar1 + 1;
    for (bVar4 = 1; bVar4 < bVar3; bVar4 = bVar4 + 1) {
      param_3[lVar2] = param_1[uVar1];
      uVar1 = uVar1 + 1;
      lVar2 = lVar2 + 1;
    }
    if ((bVar3 != 0xff) && (uVar1 != param_2)) {
      param_3[lVar2] = 0;
      lVar2 = lVar2 + 1;
    }
  }
  return lVar2;
}'''
C['delta', 'DATA_DECODE'] = r'''void FUN_1(longlong param_1,longlong param_2)
{
  cVar2 = '\0';
  lVar1 = 0;
  do {
    cVar2 = cVar2 + *(char *)(param_1 + lVar1);
    *(char *)(param_1 + lVar1) = cVar2;
    lVar1 = lVar1 + 1;
  } while (param_2 != lVar1);
  return;
}'''
C['base32', 'DATA_DECODE'] = r'''int FUN_1(byte *param_1,undefined1 *param_2)
{
  uVar2 = 0;
  uVar3 = 0;
  iVar4 = 0;
  bVar1 = *param_1;
  while (bVar1 != 0) {
    iVar5 = -0x41;
    if ((byte)(bVar1 - 0x32) < 6) {
      iVar5 = -0x18;
    }
    uVar2 = uVar2 << 5 | (uint)bVar1 + iVar5;
    uVar3 = uVar3 + 5;
    if (7 < uVar3) {
      uVar3 = uVar3 - 8;
      param_2[iVar4] = (char)(uVar2 >> ((byte)uVar3 & 0x1f));
      iVar4 = iVar4 + 1;
    }
    param_1 = param_1 + 1;
    bVar1 = *param_1;
  }
  return iVar4;
}'''
C['json_unescape', 'DATA_DECODE'] = r'''char * FUN_1(char *param_1,char *param_2)
{
  cVar1 = *param_1;
  while (cVar1 != '\0') {
    if (cVar1 == '\\') {
      param_1 = param_1 + 1;
      switch(*param_1) {
      case 'n':
        cVar1 = '\n';
        break;
      case 'r':
        cVar1 = '\r';
        break;
      case 't':
        cVar1 = '\t';
        break;
      default:
        cVar1 = *param_1;
      }
    }
    *param_2 = cVar1;
    param_2 = param_2 + 1;
    param_1 = param_1 + 1;
    cVar1 = *param_1;
  }
  *param_2 = '\0';
  return param_2;
}'''
C['utf16_pair', 'DATA_DECODE'] = r'''uint FUN_1(ushort *param_1,int *param_2)
{
  uVar1 = (uint)*param_1;
  if (((*param_1 & 0xfc00) == 0xd800) && ((param_1[1] & 0xfc00) == 0xdc00)) {
    *param_2 = 2;
    return uVar1 * 0x400 + (uint)param_1[1] + 0xfca02400;
  }
  *param_2 = 1;
  return uVar1;
}'''
C['sha256_block', 'CHECKSUM'] = r'''void FUN_1(uint *param_1,longlong param_2)
{
  lVar1 = 0;
  do {
    uVar2 = *(uint *)(param_2 + lVar1 * 4);
    local_108[lVar1] = uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18;
    lVar1 = lVar1 + 1;
  } while (lVar1 != 0x10);
  uVar3 = *param_1;
  uVar4 = param_1[4];
  lVar1 = 0;
  do {
    uVar5 = (uVar4 >> 6 | uVar4 << 0x1a) ^ (uVar4 >> 0xb | uVar4 << 0x15) ^ (uVar4 >> 0x19 | uVar4 << 7);
    uVar6 = uVar5 + (&DAT_00405000)[lVar1] + local_108[lVar1];
    uVar4 = uVar6 + uVar3;
    uVar3 = uVar6 + ((uVar3 >> 2 | uVar3 << 0x1e) ^ (uVar3 >> 0xd | uVar3 << 0x13) ^ (uVar3 >> 0x16 | uVar3 << 10));
    lVar1 = lVar1 + 1;
  } while (lVar1 != 0x40);
  *param_1 = *param_1 + uVar3;
  param_1[4] = param_1[4] + uVar4;
  return;
}'''
C['xor_sum', 'CHECKSUM'] = r'''byte FUN_1(byte *param_1,longlong param_2)
{
  bVar1 = 0;
  lVar2 = 0;
  do {
    bVar1 = bVar1 ^ param_1[lVar2];
    lVar2 = lVar2 + 1;
  } while (param_2 != lVar2);
  return bVar1;
}'''
C['ean13', 'CHECKSUM'] = r'''bool FUN_1(longlong param_1)
{
  iVar1 = 0;
  uVar2 = 0;
  do {
    iVar3 = 3;
    if ((uVar2 & 1) == 0) {
      iVar3 = 1;
    }
    iVar1 = iVar1 + (*(char *)(param_1 + uVar2) + -0x30) * iVar3;
    uVar2 = uVar2 + 1;
  } while (uVar2 != 0xc);
  return (10 - iVar1 % 10) % 10 == *(char *)(param_1 + 0xc) + -0x30;
}'''
C['rotating_sum', 'CHECKSUM'] = r'''undefined2 FUN_1(longlong param_1,int param_2)
{
  uVar1 = 0;
  iVar2 = 0;
  while (iVar2 < param_2) {
    uVar1 = (ushort)((uVar1 >> 1 | uVar1 << 0xf) + (ushort)*(byte *)(param_1 + iVar2));
    iVar2 = iVar2 + 1;
  }
  return uVar1;
}'''
C['time_text', 'CONFIG_PARSE'] = r'''bool FUN_1(char *param_1,int *param_2)
{
  if ((((byte)(*param_1 - 0x30U) < 10) && ((byte)(param_1[1] - 0x30U) < 10)) && (param_1[2] == ':')) {
    *param_2 = ((int)param_1[1] + *param_1 * 10 + -0x210) * 0x3c + (int)param_1[4] + param_1[3] * 10 + -0x210;
    return true;
  }
  return false;
}'''
C['header_split', 'CONFIG_PARSE'] = r'''int FUN_1(char *param_1,undefined8 *param_2,int param_3)
{
  iVar1 = 0;
  while ((*param_1 != '\0' && (iVar1 < param_3))) {
    param_2[(longlong)iVar1 * 2] = param_1;
    for (; (*param_1 != ':' && (*param_1 != '\0')); param_1 = param_1 + 1) {
    }
    if (*param_1 == ':') {
      *param_1 = '\0';
      param_1 = param_1 + 1;
    }
    for (; *param_1 == ' '; param_1 = param_1 + 1) {
    }
    param_2[(longlong)iVar1 * 2 + 1] = param_1;
    for (; (*param_1 != '\r' && (*param_1 != '\0')); param_1 = param_1 + 1) {
    }
    iVar1 = iVar1 + 1;
  }
  return iVar1;
}'''
C['horspool', 'PATTERN_MATCH'] = r'''int FUN_1(longlong param_1,int param_2,longlong param_3,int param_4)
{
  lVar1 = 0;
  do {
    local_418[lVar1] = param_4;
    lVar1 = lVar1 + 1;
  } while (lVar1 != 0x100);
  for (iVar2 = 0; iVar2 < param_4 + -1; iVar2 = iVar2 + 1) {
    local_418[*(byte *)(param_3 + iVar2)] = (param_4 - iVar2) + -1;
  }
  iVar3 = 0;
  while (iVar3 <= param_2 - param_4) {
    iVar4 = param_4 + -1;
    while (*(char *)(param_1 + iVar3 + iVar4) == *(char *)(param_3 + iVar4)) {
      if (iVar4 == 0) {
        return iVar3;
      }
      iVar4 = iVar4 + -1;
    }
    iVar3 = iVar3 + local_418[*(byte *)(param_1 + iVar3 + param_4 + -1)];
  }
  return -1;
}'''
C['allowed_chars', 'PATTERN_MATCH'] = r'''bool FUN_1(byte *param_1)
{
  bVar1 = *param_1;
  while (bVar1 != 0) {
    if (((0x19 < (byte)((bVar1 & 0xdf) + 0xbf)) && (9 < (byte)(bVar1 - 0x30))) && ((bVar1 != 0x2d && (bVar1 != 0x5f)))) {
      return false;
    }
    param_1 = param_1 + 1;
    bVar1 = *param_1;
  }
  return true;
}'''
C['word_in_list', 'PATTERN_MATCH'] = r'''bool FUN_1(char *param_1)
{
  pcVar1 = strstr(param_1,"error");
  if (pcVar1 == (char *)0x0) {
    pcVar1 = strstr(param_1,"fail");
    return pcVar1 != (char *)0x0;
  }
  return true;
}''', ['strstr'], ['error', 'fail']
C['crc_table_setup', None] = r'''void FUN_1(void)
{
  uVar1 = 0;
  do {
    uVar2 = uVar1;
    iVar3 = 8;
    do {
      uVar2 = uVar2 * 2 + 7;
      iVar3 = iVar3 + -1;
    } while (iVar3 != 0);
    (&DAT_00409000)[uVar1] = uVar2;
    uVar1 = uVar1 + 1;
  } while (uVar1 != 0x100);
  return;
}'''
C['itoa', None] = r'''void FUN_1(uint param_1,char *param_2)
{
  iVar1 = 0;
  do {
    local_28[iVar1] = (char)(param_1 % 10) + '0';
    iVar1 = iVar1 + 1;
    bVar2 = 9 < param_1;
    param_1 = param_1 / 10;
  } while (bVar2);
  do {
    iVar1 = iVar1 + -1;
    *param_2 = local_28[iVar1];
    param_2 = param_2 + 1;
  } while (iVar1 != 0);
  *param_2 = '\0';
  return;
}'''
C['bubble', None] = r'''void FUN_1(int *param_1,int param_2)
{
  do {
    bVar1 = false;
    lVar2 = 0;
    do {
      iVar3 = param_1[lVar2];
      iVar4 = param_1[lVar2 + 1];
      if (iVar4 < iVar3) {
        param_1[lVar2] = iVar4;
        param_1[lVar2 + 1] = iVar3;
        bVar1 = true;
      }
      lVar2 = lVar2 + 1;
    } while (lVar2 != param_2 + -1);
  } while (bVar1);
  return;
}'''
C['list_length', None] = r'''int FUN_1(longlong param_1)
{
  iVar1 = 0;
  for (; param_1 != 0; param_1 = *(longlong *)(param_1 + 8)) {
    iVar1 = iVar1 + 1;
  }
  return iVar1;
}'''
C['reg_and_write', 'FILE_WRITE+REGISTRY'] = r'''void FUN_1(char *param_1)
{
  LVar1 = RegOpenKeyExW((HKEY)0xffffffff80000002,L"Software\\X",0,0x20019,&local_18);
  if (LVar1 == 0) {
    RegQueryValueExW(local_18,L"V",(LPDWORD)0x0,(LPDWORD)0x0,local_118,&local_20);
    _File = fopen(param_1,"w");
    fprintf(_File,"%s\n",local_118);
    fclose(_File);
  }
  return;
}''', ['RegOpenKeyExW', 'RegQueryValueExW', 'fopen', 'fprintf', 'fclose']


@pytest.mark.parametrize('key', list(C), ids=lambda k: k[0])
def test_textbook(key):
    case = C[key] if isinstance(C[key], tuple) else (C[key],)
    got = a0.classify(view(*case))
    assert '+'.join(got['labels']) == (key[1] or ''), got
