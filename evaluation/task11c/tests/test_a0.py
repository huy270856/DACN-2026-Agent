"""A0 on hand-written pseudocode of textbook functions (general knowledge, not taken from the corpus)."""
import sys
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).parents[1] / 'arms'))
import a0_rules as a0  # noqa: E402


def view(code, apis=(), strings=()):
    return {'address': '0x1', 'code': code.strip(), 'apis': list(apis), 'strings': list(strings), 'size': 1, 'decompiled': True}


C = {}
C['crc32_bitwise', 'CHECKSUM'] = r'''uint FUN_1(byte *param_1,longlong param_2)
{
  uint uVar1;
  uVar1 = 0xffffffff;
  while (param_2 != 0) {
    uVar1 = uVar1 ^ *param_1;
    iVar2 = 8;
    do {
      uVar1 = -(uVar1 & 1) & 0xedb88320 ^ uVar1 >> 1;
      iVar2 = iVar2 + -1;
    } while (iVar2 != 0);
    param_1 = param_1 + 1;
    param_2 = param_2 + -1;
  }
  return ~uVar1;
}'''
C['crc16_table', 'CHECKSUM'] = r'''ushort FUN_1(byte *param_1,longlong param_2)
{
  uVar1 = 0;
  lVar2 = 0;
  do {
    uVar1 = *(ushort *)(&DAT_00405000 + (ulonglong)(byte)(param_1[lVar2] ^ (byte)(uVar1 >> 8)) * 2) ^ uVar1 << 8;
    lVar2 = lVar2 + 1;
  } while (param_2 != lVar2);
  return uVar1;
}'''
C['fletcher', 'CHECKSUM'] = r'''uint FUN_1(byte *param_1,longlong param_2)
{
  uVar1 = 0;
  uVar2 = 0;
  if (param_2 != 0) {
    lVar3 = 0;
    do {
      uVar1 = (uVar1 + param_1[lVar3]) % 0xff;
      uVar2 = (uVar2 + uVar1) % 0xff;
      lVar3 = lVar3 + 1;
    } while (param_2 != lVar3);
  }
  return uVar2 << 8 | uVar1;
}'''
C['luhn', 'CHECKSUM'] = r'''bool FUN_1(char *param_1)
{
  iVar3 = 0;
  bVar1 = false;
  sVar2 = strlen(param_1);
  for (iVar4 = (int)sVar2 + -1; -1 < iVar4; iVar4 = iVar4 + -1) {
    iVar5 = param_1[iVar4] + -0x30;
    if (bVar1) {
      iVar6 = iVar5 * 2;
      iVar5 = iVar6 + -9;
      if (iVar6 < 10) {
        iVar5 = iVar6;
      }
    }
    iVar3 = iVar3 + iVar5;
    bVar1 = !bVar1;
  }
  return iVar3 % 10 == 0;
}'''
C['djb2', 'CHECKSUM'] = r'''uint FUN_1(byte *param_1)
{
  uVar1 = 0x1505;
  bVar2 = *param_1;
  while (bVar2 != 0) {
    param_1 = param_1 + 1;
    uVar1 = uVar1 * 0x21 + (uint)bVar2;
    bVar2 = *param_1;
  }
  return uVar1;
}'''
C['inet_sum', 'CHECKSUM'] = r'''ushort FUN_1(ushort *param_1,int param_2)
{
  uVar1 = 0;
  for (; 1 < param_2; param_2 = param_2 + -2) {
    uVar1 = uVar1 + *param_1;
    param_1 = param_1 + 1;
  }
  uVar1 = (uVar1 >> 0x10) + (uVar1 & 0xffff);
  return ~((short)(uVar1 >> 0x10) + (short)uVar1);
}'''
C['base64_table', 'DATA_DECODE'] = r'''int FUN_1(byte *param_1,undefined1 *param_2)
{
  uVar2 = 0;
  iVar3 = 0;
  iVar4 = 0;
  bVar1 = *param_1;
  while ((bVar1 != 0 && (bVar1 != 0x3d))) {
    uVar2 = uVar2 << 6 | (int)(char)(&DAT_00405010)[bVar1];
    iVar3 = iVar3 + 6;
    if (7 < iVar3) {
      iVar3 = iVar3 + -8;
      param_2[iVar4] = (char)(uVar2 >> ((byte)iVar3 & 0x1f));
      iVar4 = iVar4 + 1;
    }
    param_1 = param_1 + 1;
    bVar1 = *param_1;
  }
  return iVar4;
}'''
C['hex_decode', 'DATA_DECODE'] = r'''int FUN_1(byte *param_1,byte *param_2,int param_3)
{
  iVar5 = 0;
  do {
    bVar1 = *param_1;
    iVar2 = bVar1 - 0x30;
    if (9 < (byte)(bVar1 - 0x30)) {
      iVar2 = (bVar1 | 0x20) - 0x57;
    }
    bVar3 = param_1[1];
    iVar4 = bVar3 - 0x30;
    if (9 < (byte)(bVar3 - 0x30)) {
      iVar4 = (bVar3 | 0x20) - 0x57;
    }
    param_2[iVar5] = (byte)(iVar2 << 4) | (byte)iVar4;
    param_1 = param_1 + 2;
    iVar5 = iVar5 + 1;
  } while (iVar5 != param_3);
  return iVar5;
}'''
C['url_decode', 'DATA_DECODE'] = r'''void FUN_1(char *param_1,char *param_2)
{
  cVar1 = *param_1;
  while (cVar1 != '\0') {
    if (cVar1 == '%') {
      iVar2 = isxdigit((int)param_1[1]);
      if (iVar2 != 0) {
        iVar3 = param_1[1] + -0x30;
        if ('9' < param_1[1]) {
          iVar3 = (param_1[1] & 0xdfU) - 0x37;
        }
        iVar4 = (int)param_1[2] + -0x30;
        *param_2 = (char)(iVar3 << 4) + (char)iVar4;
        param_1 = param_1 + 2;
      }
    }
    else if (cVar1 == '+') {
      *param_2 = ' ';
    }
    else {
      *param_2 = cVar1;
    }
    param_2 = param_2 + 1;
    param_1 = param_1 + 1;
    cVar1 = *param_1;
  }
  *param_2 = '\0';
  return;
}'''
C['packbits', 'DATA_DECODE'] = r'''int FUN_1(byte *param_1,int param_2,undefined1 *param_3)
{
  iVar1 = 0;
  iVar2 = 0;
  while (iVar1 < param_2) {
    bVar4 = param_1[iVar1];
    iVar1 = iVar1 + 1;
    if ((char)bVar4 < '\0') {
      if (bVar4 != 0x80) {
        iVar5 = 0x101 - (uint)bVar4;
        uVar3 = param_1[iVar1];
        do {
          param_3[iVar2] = uVar3;
          iVar2 = iVar2 + 1;
          iVar5 = iVar5 + -1;
        } while (iVar5 != 0);
        iVar1 = iVar1 + 1;
      }
    }
    else {
      iVar5 = bVar4 + 1;
      do {
        param_3[iVar2] = param_1[iVar1];
        iVar1 = iVar1 + 1;
        iVar2 = iVar2 + 1;
        iVar5 = iVar5 + -1;
      } while (iVar5 != 0);
    }
  }
  return iVar2;
}'''
C['rle_pairs', 'DATA_DECODE'] = r'''int FUN_1(byte *param_1,int param_2,undefined1 *param_3)
{
  iVar2 = 0;
  iVar1 = 0;
  while (iVar1 + 1 < param_2) {
    bVar4 = param_1[iVar1];
    uVar3 = param_1[iVar1 + 1];
    uVar5 = (uint)bVar4;
    while (uVar5 != 0) {
      param_3[iVar2] = uVar3;
      iVar2 = iVar2 + 1;
      uVar5 = uVar5 - 1;
    }
    iVar1 = iVar1 + 2;
  }
  return iVar2;
}'''
C['lzss', 'DATA_DECODE'] = r'''int FUN_1(byte *param_1,int param_2,longlong param_3)
{
  iVar1 = 0;
  iVar6 = 0;
  while (iVar1 < param_2) {
    uVar2 = (uint)param_1[iVar1];
    iVar1 = iVar1 + 1;
    iVar7 = 8;
    do {
      if ((uVar2 & 1) == 0) {
        uVar3 = (uint)param_1[iVar1] | (param_1[iVar1 + 1] & 0xf0) << 4;
        iVar4 = (param_1[iVar1 + 1] & 0xf) + 3;
        iVar1 = iVar1 + 2;
        do {
          *(undefined1 *)(param_3 + iVar6) = *(undefined1 *)(param_3 + (int)(iVar6 - uVar3));
          iVar6 = iVar6 + 1;
          iVar4 = iVar4 + -1;
        } while (iVar4 != 0);
      }
      else {
        *(byte *)(param_3 + iVar6) = param_1[iVar1];
        iVar1 = iVar1 + 1;
        iVar6 = iVar6 + 1;
      }
      uVar2 = uVar2 >> 1;
      iVar7 = iVar7 + -1;
    } while (iVar7 != 0);
  }
  return iVar6;
}'''
C['utf8', 'DATA_DECODE'] = r'''int FUN_1(byte *param_1,uint *param_2)
{
  bVar1 = *param_1;
  if ((char)bVar1 < '\0') {
    if ((bVar1 & 0xe0) == 0xc0) {
      *param_2 = (bVar1 & 0x1f) << 6 | param_1[1] & 0x3f;
      return 2;
    }
    if ((bVar1 & 0xf0) == 0xe0) {
      *param_2 = (bVar1 & 0xf) << 0xc | (param_1[1] & 0x3f) << 6 | param_1[2] & 0x3f;
      return 3;
    }
    return 0;
  }
  *param_2 = (uint)bVar1;
  return 1;
}'''
C['rc4_step', 'DATA_DECODE'] = r'''void FUN_1(byte *param_1,byte *param_2,longlong param_3)
{
  bVar1 = param_1[0x100];
  bVar2 = param_1[0x101];
  lVar5 = 0;
  do {
    bVar1 = bVar1 + 1;
    bVar3 = param_1[bVar1];
    bVar2 = bVar2 + bVar3;
    bVar4 = param_1[bVar2];
    param_1[bVar1] = bVar4;
    param_1[bVar2] = bVar3;
    param_2[lVar5] = param_2[lVar5] ^ param_1[(byte)(bVar4 + bVar3)];
    lVar5 = lVar5 + 1;
  } while (param_3 != lVar5);
  return;
}'''
C['varint', 'DATA_DECODE'] = r'''byte * FUN_1(byte *param_1,ulonglong *param_2)
{
  uVar2 = 0;
  uVar3 = 0;
  do {
    bVar1 = *param_1;
    param_1 = param_1 + 1;
    uVar2 = uVar2 | (ulonglong)(bVar1 & 0x7f) << (uVar3 & 0x3f);
    uVar3 = uVar3 + 7;
  } while ((char)bVar1 < '\0');
  *param_2 = uVar2;
  return param_1;
}'''
C['glob', 'PATTERN_MATCH'] = r'''undefined8 FUN_1(char *param_1,char *param_2)
{
  cVar1 = *param_1;
  while (cVar1 != '\0') {
    if (cVar1 == '*') {
      do {
        param_1 = param_1 + 1;
      } while (*param_1 == '*');
      do {
        uVar2 = FUN_1(param_1,param_2);
        if ((int)uVar2 != 0) {
          return 1;
        }
        cVar1 = *param_2;
        param_2 = param_2 + 1;
      } while (cVar1 != '\0');
      return 0;
    }
    if (*param_2 == '\0') {
      return 0;
    }
    if ((cVar1 != '?') && (cVar1 != *param_2)) {
      return 0;
    }
    param_1 = param_1 + 1;
    param_2 = param_2 + 1;
    cVar1 = *param_1;
  }
  return (ulonglong)(*param_2 == '\0');
}'''
C['find_bytes', 'PATTERN_MATCH'] = r'''longlong FUN_1(longlong param_1,ulonglong param_2,longlong param_3,ulonglong param_4)
{
  if (param_4 <= param_2) {
    lVar1 = 0;
    do {
      uVar2 = 0;
      while (*(char *)(param_1 + lVar1 + uVar2) == *(char *)(param_3 + uVar2)) {
        uVar2 = uVar2 + 1;
        if (param_4 == uVar2) {
          return lVar1;
        }
      }
      lVar1 = lVar1 + 1;
    } while (lVar1 != (param_2 - param_4) + 1);
  }
  return -1;
}'''
C['masked_signature', 'PATTERN_MATCH'] = r'''longlong FUN_1(byte *param_1,longlong param_2,byte *param_3,byte *param_4,ulonglong param_5)
{
  lVar1 = 0;
  do {
    uVar2 = 0;
    while (((param_1[lVar1 + uVar2] ^ param_3[uVar2]) & param_4[uVar2]) == 0) {
      uVar2 = uVar2 + 1;
      if (param_5 <= uVar2) {
        return lVar1;
      }
    }
    lVar1 = lVar1 + 1;
  } while (lVar1 != param_2);
  return -1;
}'''
C['netmask_rules', 'PATTERN_MATCH'] = r'''int FUN_1(uint param_1)
{
  iVar1 = 0;
  do {
    if ((param_1 & (&DAT_00405004)[(longlong)iVar1 * 3]) == (&DAT_00405000)[(longlong)iVar1 * 3]) {
      return (&DAT_00405008)[(longlong)iVar1 * 3];
    }
    iVar1 = iVar1 + 1;
  } while (iVar1 != 6);
  return 0;
}'''
C['name_list', 'PATTERN_MATCH'] = (r'''int FUN_1(char *param_1)
{
  lVar2 = 0;
  do {
    iVar1 = _stricmp(param_1,(&PTR_s_jpg_00405000)[lVar2]);
    if (iVar1 == 0) {
      return (int)lVar2;
    }
    lVar2 = lVar2 + 1;
  } while (lVar2 != 5);
  return -1;
}''', ['_stricmp'])
C['magic_bytes', 'PATTERN_MATCH'] = r'''undefined4 FUN_1(byte *param_1,ulonglong param_2)
{
  if (3 < param_2) {
    if (*(int *)param_1 == 0x474e5089) {
      return 1;
    }
    if ((*param_1 == 0xff) && (param_1[1] == 0xd8)) {
      return 2;
    }
    if (*(int *)param_1 == 0x4034b50) {
      return 3;
    }
    if (*(int *)param_1 == 0x46445025) {
      return 4;
    }
  }
  return 0;
}'''
C['ends_with', 'PATTERN_MATCH'] = r'''bool FUN_1(char *param_1,char *param_2)
{
  sVar1 = strlen(param_1);
  sVar2 = strlen(param_2);
  if (sVar1 < sVar2) {
    return false;
  }
  iVar3 = _stricmp(param_1 + (sVar1 - sVar2),param_2);
  return iVar3 == 0;
}''', ['strlen', '_stricmp']
C['version', 'CONFIG_PARSE'] = r'''undefined8 FUN_1(byte *param_1,uint *param_2)
{
  iVar1 = 0;
  do {
    uVar3 = 0;
    bVar2 = *param_1;
    if (9 < (byte)(bVar2 - 0x30)) {
      return 0;
    }
    do {
      uVar3 = ((uint)bVar2 + uVar3 * 10) - 0x30;
      param_1 = param_1 + 1;
      bVar2 = *param_1;
    } while ((byte)(bVar2 - 0x30) < 10);
    param_2[iVar1] = uVar3;
    iVar1 = iVar1 + 1;
    if (bVar2 == 0x2e) {
      param_1 = param_1 + 1;
    }
  } while (iVar1 != 3);
  return 1;
}'''
C['size_suffix', 'CONFIG_PARSE'] = r'''ulonglong FUN_1(char *param_1)
{
  uVar1 = strtoull(param_1,&local_10,10);
  switch(*local_10) {
  case 'G':
  case 'g':
    uVar1 = uVar1 << 10;
  case 'M':
  case 'm':
    uVar1 = uVar1 << 10;
  case 'K':
  case 'k':
    return uVar1 << 10;
  }
  return uVar1;
}''', ['strtoull']
C['key_value', 'CONFIG_PARSE'] = r'''undefined8 FUN_1(char *param_1,longlong *param_2,longlong *param_3)
{
  for (; (*param_1 == ' ' || (*param_1 == '\t')); param_1 = param_1 + 1) {
  }
  if ((*param_1 == '#') || (*param_1 == '\0')) {
    return 0;
  }
  pcVar1 = strchr(param_1,0x3d);
  if (pcVar1 == (char *)0x0) {
    return 0;
  }
  *pcVar1 = '\0';
  *param_2 = (longlong)param_1;
  *param_3 = (longlong)(pcVar1 + 1);
  return 1;
}''', ['strchr']
C['sscanf_date', 'CONFIG_PARSE'] = r'''bool FUN_1(undefined8 param_1,int *param_2)
{
  iVar1 = sscanf(param_1,"%d-%d-%d",param_2,param_2 + 1,param_2 + 2);
  return iVar1 == 3;
}''', ['sscanf'], ['%d-%d-%d']
C['ipv4', 'CONFIG_PARSE'] = r'''bool FUN_1(byte *param_1,uint *param_2)
{
  uVar1 = 0;
  iVar2 = 4;
  while( true ) {
    uVar3 = 0;
    bVar4 = *param_1;
    while ((byte)(bVar4 - 0x30) < 10) {
      uVar3 = (bVar4 - 0x30) + uVar3 * 10;
      param_1 = param_1 + 1;
      bVar4 = *param_1;
    }
    if (0xff < uVar3) {
      return false;
    }
    uVar1 = uVar1 << 8 | uVar3;
    iVar2 = iVar2 + -1;
    if (iVar2 == 0) break;
    if (*param_1 != 0x2e) {
      return false;
    }
    param_1 = param_1 + 1;
  }
  *param_2 = uVar1;
  return *param_1 == 0;
}'''
C['options', 'CONFIG_PARSE'] = r'''void FUN_1(int param_1,longlong param_2,undefined4 *param_3)
{
  lVar1 = 1;
  do {
    pcVar2 = *(char **)(param_2 + lVar1 * 8);
    iVar3 = strcmp(pcVar2,"--verbose");
    if (iVar3 == 0) {
      *param_3 = 1;
    }
    else {
      iVar3 = strcmp(pcVar2,"--out");
      if (iVar3 == 0) {
        lVar1 = lVar1 + 1;
        *(undefined8 *)(param_3 + 2) = *(undefined8 *)(param_2 + lVar1 * 8);
      }
    }
    lVar1 = lVar1 + 1;
  } while (lVar1 < param_1);
  return;
}''', ['strcmp'], ['--verbose', '--out']
C['hex_encode', None] = r'''void FUN_1(byte *param_1,longlong param_2,char *param_3)
{
  lVar1 = 0;
  do {
    param_3[lVar1 * 2] = "0123456789abcdef"[param_1[lVar1] >> 4];
    param_3[lVar1 * 2 + 1] = "0123456789abcdef"[param_1[lVar1] & 0xf];
    lVar1 = lVar1 + 1;
  } while (param_2 != lVar1);
  return;
}''', [], ['0123456789abcdef']
C['array_total', None] = r'''int FUN_1(longlong param_1,int param_2)
{
  iVar1 = 0;
  lVar2 = 0;
  do {
    iVar1 = iVar1 + *(int *)(param_1 + 8 + lVar2 * 0x10);
    lVar2 = lVar2 + 1;
  } while (param_2 != lVar2);
  return iVar1;
}'''
C['copy', None] = r'''void FUN_1(undefined1 *param_1,undefined1 *param_2,longlong param_3)
{
  lVar1 = 0;
  do {
    param_1[lVar1] = param_2[lVar1];
    lVar1 = lVar1 + 1;
  } while (param_3 != lVar1);
  return;
}'''
C['console_read', None] = r'''void FUN_1(char *param_1)
{
  pFVar1 = (FILE *)__acrt_iob_func(0);
  fgets(param_1,0x50,pFVar1);
  return;
}''', ['fgets', '__acrt_iob_func']
C['callback_only', None] = r'''void FUN_1(longlong param_1)
{
  *(code **)(param_1 + 8) = ReadFile;
  return;
}''', ['ReadFile']
C['map_view', 'FILE_READ'] = r'''LPVOID FUN_1(HANDLE param_1)
{
  hObject = CreateFileMappingA(param_1,(LPSECURITY_ATTRIBUTES)0x0,2,0,0,(LPCSTR)0x0);
  pvVar1 = MapViewOfFile(hObject,4,0,0,0);
  CloseHandle(hObject);
  return pvVar1;
}''', ['CreateFileMappingA', 'MapViewOfFile', 'CloseHandle']
C['popen_read', 'FILE_READ+PROCESS_CREATE'] = r'''void FUN_1(char *param_1,char *param_2)
{
  _File = _popen(param_1,"r");
  fgets(param_2,0x100,_File);
  _pclose(_File);
  return;
}''', ['_popen', 'fgets', '_pclose'], ['r']


@pytest.mark.parametrize('key', list(C), ids=lambda k: k[0])
def test_textbook(key):
    case = C[key] if isinstance(C[key], tuple) else (C[key],)
    got = a0.classify(view(*case))
    assert '+'.join(got['labels']) == (key[1] or ''), got
