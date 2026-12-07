"""Narrow, structural iOS 14 A12-family iBEC compatibility patching.

The bundled Cryptic binary calls an unimplemented generic signature-patch
provider for iBoot 6723 builds.  Kairos can still supply its bounded
kernel-debug change, but its older RSA and boot-argument finders may select an
invalid address on iOS 14 images.  This module makes the signature change only
after a unique Image4 callback shape has been verified, then masks Kairos's
RSA phase and handles the one verified boot-argument path separately.

No device is contacted here.  Every helper operates on already-decrypted
iBEC bytes and fails closed when the expected iOS 14 layout is absent.
"""

from __future__ import annotations


class PatchError(RuntimeError):
    """The input cannot be proven to match the supported iOS 14 layout."""


PACIBSP = 0xD503237F
RETAB = 0xD65F0FFF
MOVZ_X0_ZERO = 0xD2800000
MOVZ_X0_ONE = 0xD2800020
NOP = 0xD503201F
IMG4_MAGIC = b'IMG4\0'
KAIROS_MASKED_IMG4_MAGIC = b'JMG4\0'
KERNELCACHE_INVALID = b'Kernelcache image not valid'

# ARM64 MSR encodings used by iBoot to make the kernel text range immutable.
# The public A12-family reference patcher disables only the CTRR control/lock
# writes below; keep the decoded fields here rather than matching a broad byte
# signature so that the same check works across iOS 14 point releases.
CTRR_MSR_MASK = 0xFFF00000
CTRR_MSR_VALUE = 0xD5100000
CTRR_CODE_TAIL = 0x1000


def _require(value, message):
    if not value:
        raise PatchError(message)


def _word(data, offset):
    return int.from_bytes(data[offset:offset + 4], 'little')


def _put_word(data, offset, value):
    data[offset:offset + 4] = value.to_bytes(4, 'little')


def _is_conditional_branch(word):
    return (word & 0xFF000010) == 0x54000000


def _is_cbz_or_cbnz(word):
    return (word & 0x7E000000) == 0x34000000


def _is_ldr_x_imm16(word):
    # LDR Xt, [Xn, #0x10], unsigned immediate form.
    return (word & 0xFFC00000) == 0xF9400000 and ((word >> 10) & 0xFFF) == 2


def _is_ldr_x(word):
    return (word & 0xFFC00000) == 0xF9400000


def _is_cmp_immediate(word, register, immediate):
    # CMP Wn/Xn, #imm is SUBS WZR/XZR, Wn/Xn, #imm.  Ignore only SF so this
    # accepts the W guard in 14.0-14.4 and the X selector in all releases.
    return ((word & 0x7FC003FF) == (0x7100001F | (register << 5)) and
            ((word >> 10) & 0xFFF) == immediate)


def _is_cmp_register(word):
    return (word & 0xFFE0FC1F) in (0x6B00001F, 0xEB00001F)


def _is_return(word):
    return word == RETAB or (word & 0xFFFFFC1F) == 0xD65F0000


def _is_adrp(word):
    return (word & 0x9F000000) == 0x90000000


def _is_mov_register_to_zero(word):
    # MOV X0, Xm / MOV W0, Wm aliases of ORR with XZR/WZR.
    return (word & 0xFFE0FFE0) in (0xAA0003E0, 0x2A0003E0)


def _conditional_branch_target(offset, word):
    immediate = (word >> 5) & 0x7FFFF
    if immediate & (1 << 18):
        immediate -= 1 << 19
    return offset + (immediate << 2)


def _find_image4_callback_anchor(data):
    """Return the unique Image4 callback type-switch anchor.

    The checked A12-family iOS 14 iBECs have one of these equivalent prologues:
    a callback-enable guard followed by Xn->size dispatch for 4, 2 and 1.
    The guard was compiled as CMP/B.NE through 14.4 and CBZ from 14.5 onward.
    """
    anchors = []
    for offset in range(0x300, len(data) - 32, 4):
        word = _word(data, offset)
        if (_is_cmp_immediate(word, (word >> 5) & 0x1F, 1) and
                _is_conditional_branch(_word(data, offset + 4))):
            ldr_offset = offset + 8
        elif _is_cbz_or_cbnz(word):
            ldr_offset = offset + 4
        else:
            continue

        ldr = _word(data, ldr_offset)
        if not _is_ldr_x_imm16(ldr):
            continue
        register = ldr & 0x1F
        if (_is_cmp_immediate(_word(data, ldr_offset + 4), register, 4) and
                _is_conditional_branch(_word(data, ldr_offset + 8)) and
                _is_cmp_immediate(_word(data, ldr_offset + 12), register, 2) and
                _is_conditional_branch(_word(data, ldr_offset + 16)) and
                _is_cmp_immediate(_word(data, ldr_offset + 20), register, 1) and
                _is_conditional_branch(_word(data, ldr_offset + 24))):
            anchors.append((offset, ldr_offset))

    _require(len(anchors) == 1,
             'iOS 14 Image4 回调锚点必须唯一，实际找到 {}'.format(len(anchors)))
    return anchors[0]


def _find_function_start(data, anchor):
    lower = max(0x300, anchor - 0x200)
    starts = [offset for offset in range(lower, anchor + 1, 4)
              if _word(data, offset) == PACIBSP]
    _require(starts, 'Image4 回调前未找到 PACIBSP 函数序言')
    return starts[-1]


def _find_function_return(data, anchor):
    # The callback is small in every supported iOS 14 release.  Limiting the
    # scan keeps an unrelated later function from being treated as its tail.
    for offset in range(anchor + 4, min(len(data) - 3, anchor + 0x5000), 4):
        if _is_return(_word(data, offset)):
            return offset
    raise PatchError('Image4 回调后未找到可信的函数返回')


def _stack_guard_return_branch(data, offset, function_return):
    """Recognise the cookie-failure B.NE directly before the epilogue."""
    word = _word(data, offset)
    if not (_is_conditional_branch(word) and (word & 0xF) == 1):
        return False
    if not (function_return - 0x28 <= offset < function_return):
        return False
    target = _conditional_branch_target(offset, word)
    if not (function_return < target <= function_return + 0x100):
        return False
    if offset < 16:
        return False
    return (_is_adrp(_word(data, offset - 16)) and
            _word(data, offset - 12) == NOP and
            _is_ldr_x(_word(data, offset - 8)) and
            _is_cmp_register(_word(data, offset - 4)))


def _find_return_patch(data, anchor, function_return):
    # This deliberately mirrors the maintained iBoot64Patcher strategy: a
    # final MOV X0, status is best; newer 14.5+ functions leave the status in
    # X0, so their verified stack-cookie branch is replaced instead.
    for offset in range(function_return - 4,
                        max(anchor, function_return - 0x100) - 1, -4):
        word = _word(data, offset)
        if _is_mov_register_to_zero(word):
            return offset, 'return_status_register'
        if _stack_guard_return_branch(data, offset, function_return):
            return offset, 'stack_guard_return_zero'
    raise PatchError('Image4 回调尾部没有可信的成功返回位置')


def patch_ios14_img4_signature(stock):
    """Return a structurally verified Image4-signature-bypassed iBEC.

    The scope is intentionally narrow: callers must supply an iOS 14 A12
    iBEC.  The routine will not guess a patch site for a different layout.
    """
    _require(128 * 1024 <= len(stock) <= 8 * 1024 * 1024,
             'iBEC 长度不在合理范围内')
    _require(b'iBoot-6723' in stock[:2048],
             '不是受支持的 iOS 14 iBoot-6723 输入')
    anchor, selector = _find_image4_callback_anchor(stock)
    function_start = _find_function_start(stock, anchor)
    function_return = _find_function_return(stock, selector)
    patch_offset, kind = _find_return_patch(stock, selector, function_return)
    original = _word(stock, patch_offset)
    _require(original != MOVZ_X0_ZERO, 'Image4 成功返回位置已经被修改')

    patched = bytearray(stock)
    _put_word(patched, patch_offset, MOVZ_X0_ZERO)
    return bytes(patched), {
        'method': 'ios14_image4_structural_return',
        'anchor_offset': anchor,
        'selector_offset': selector,
        'function_start': function_start,
        'function_return': function_return,
        'patch_offset': patch_offset,
        'patch_kind': kind,
        'original_word': '{:08x}'.format(original),
        'replacement_word': '{:08x}'.format(MOVZ_X0_ZERO),
    }


def mask_img4_for_kairos(image):
    """Prevent Kairos's obsolete RSA finder from running for one invocation."""
    positions = []
    start = 0
    while True:
        position = image.find(IMG4_MAGIC, start)
        if position < 0:
            break
        positions.append(position)
        start = position + 1
    _require(len(positions) == 1,
             'IMG4 标记必须唯一，实际找到 {}'.format(len(positions)))
    offset = positions[0]
    masked = bytearray(image)
    masked[offset:offset + len(IMG4_MAGIC)] = KAIROS_MASKED_IMG4_MAGIC
    return bytes(masked), {
        'offset': offset,
        'original': IMG4_MAGIC,
        'masked': KAIROS_MASKED_IMG4_MAGIC,
    }


def restore_img4_after_kairos(image, token):
    _require(len(image) >= token['offset'] + len(token['masked']),
             'Kairos 输出过短，无法恢复 IMG4 标记')
    offset = token['offset']
    _require(image[offset:offset + len(token['masked'])] == token['masked'],
             'Kairos 意外改动了临时 IMG4 标记')
    restored = bytearray(image)
    restored[offset:offset + len(token['original'])] = token['original']
    return bytes(restored)


def diff_ranges(before, after):
    _require(len(before) == len(after), '补丁前后的 iBoot 长度不一致')
    ranges, start = [], None
    for index, (left, right) in enumerate(zip(before, after)):
        if left != right and start is None:
            start = index
        elif left == right and start is not None:
            ranges.append([start, index - start])
            start = None
    if start is not None:
        ranges.append([start, len(before) - start])
    return ranges


def verify_kairos_debug_only(before, after):
    """Accept only the bounded kernel-debug change from Kairos.

    Kairos's iOS 14.5+ boot-argument finder redirects a later NOP after the
    ``rd=md0`` parser.  A device-side check showed that this can leave the
    kernel with the stock ``rd=md0 -progress -restore`` arguments.  Keep its
    independently useful debug patch, but use the verified parser path below
    for boot arguments.
    """
    _require(len(before) == len(after), 'Kairos 改变了 iBoot 文件长度')
    ranges = diff_ranges(before, after)
    _require(ranges, 'Kairos 没有产生 kernel-debug 改动')
    # A four-byte instruction replacement may leave one or more bytes equal,
    # so byte-level diff ranges are not necessarily four-byte aligned.  Group
    # every changed byte by its containing instruction.
    code_offsets = {
        index & ~3 for index, (left, right) in enumerate(zip(before, after))
        if left != right
    }
    _require(all(offset + 4 <= len(after) for offset in code_offsets),
             'Kairos 在 iBoot 末尾产生了不完整的指令改动')
    code_words, debug_offsets = len(code_offsets), []
    for word_offset in sorted(code_offsets):
        if (_word(after, word_offset) == MOVZ_X0_ONE and
                _word(before, word_offset) != MOVZ_X0_ONE):
            debug_offsets.append(word_offset)
    _require(code_words <= 16,
             'Kairos 产生了过多的非启动参数改动: {}'.format(code_words))
    _require(debug_offsets,
             'Kairos 输出没有可验证的 kernel-debug MOVZ X0,#1 改动')
    return {
        'code_words_changed': code_words,
        'debug_patch_offsets': debug_offsets,
        'diff_ranges': ranges,
    }


IBOOT_BASE_OFFSET = 0x300
LATE_BOOTARGS = b'rd=md0\0 -progress\0 -restore\0'
EARLY_BOOTARGS = b'rd=md0 -progress -restore\0'
BOOTARGS_SCRATCHES = (
    (b'setpicture optmask', 'setpicture_help'),
    (b'/System/Library/Caches/com.apple.kernelcaches/kernelcache', 'kernelcache_path'),
)


def _u64(data, offset):
    _require(offset >= 0 and offset + 8 <= len(data), 'iBoot 基址字段越界')
    return int.from_bytes(data[offset:offset + 8], 'little')


def _sign_extend(value, bits):
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def _is_adr(word):
    return (word & 0x9F000000) == 0x10000000


def _adr_target(base, offset, word):
    _require(_is_adr(word), '预期 ADR 指令')
    raw = (((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 3)
    return base + offset + _sign_extend(raw, 21)


def _encode_adr(register, pc, target):
    delta = target - pc
    _require(-(1 << 20) <= delta < (1 << 20), '启动参数字符串超出 ADR 可达范围')
    return (0x10000000 | ((delta & 3) << 29) |
            (((delta >> 2) & 0x7FFFF) << 5) | register)


def _encode_b(pc, target):
    delta = target - pc
    _require(delta % 4 == 0 and -(1 << 27) <= delta < (1 << 27),
             'iBoot 启动参数分支目标无效')
    return 0x14000000 | ((delta >> 2) & 0x03FFFFFF)


def _decode_branch_target(base, offset, word):
    """Return a direct non-call branch target, or None for another opcode."""
    # CBZ/CBNZ.  The checked iOS 14 layouts use this to enter the empty-
    # bootargs case; accepting B.cond and B keeps the parser structural while
    # deliberately excluding BL calls.
    if (word & 0x7E000000) == 0x34000000:
        return base + offset + (_sign_extend((word >> 5) & 0x7FFFF, 19) << 2)
    if (word & 0xFF000010) == 0x54000000:
        return base + offset + (_sign_extend((word >> 5) & 0x7FFFF, 19) << 2)
    if (word & 0xFC000000) == 0x14000000:
        return base + offset + (_sign_extend(word & 0x03FFFFFF, 26) << 2)
    return None


def _find_kernelcache_error_patch(data, base):
    """Locate the checked iOS 14 Pass-N kernelcache return branch.

    Image4 acceptance and kernel-cache loading are separate iBoot paths.  The
    latter reports ``Kernelcache image not valid`` only after ``bootx``, which
    explains why a USB upload acknowledgement alone is not enough evidence.
    The earlier implementation selected a nearby CBZ guard, not the return
    edge that rejects the kernelcache.  The public direct-iBEC Pass-N flow
    instead follows a *direct B* from before the first verified error reference
    into that reference's cleanup block.  Replicate that narrow relationship:
    direct B only (never BL), within a bounded window, and only to the first
    matching reference's small cleanup range.  If the layout differs, stop
    instead of turning an unrelated guard into a NOP.
    """
    error_offsets = _all_offsets(data, KERNELCACHE_INVALID)
    _require(len(error_offsets) == 1,
             'Kernelcache 失败文本必须唯一，实际找到 {}'.format(len(error_offsets)))
    error_offset = error_offsets[0]
    references = []
    for offset in range(0x300, len(data) - 8, 4):
        word = _word(data, offset)
        if _is_adr(word) and _adr_target(base, offset, word) == base + error_offset:
            references.append(offset)
            continue
        if not _is_adrp(word):
            continue
        page = ((base + offset) & ~0xFFF) + (_sign_extend(
            (((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 3), 21) << 12)
        register = word & 0x1F
        for add_offset in range(offset + 4, min(len(data) - 3, offset + 0x88), 4):
            add = _word(data, add_offset)
            if ((add & 0xFF800000) == 0x91000000 and
                    ((add >> 5) & 0x1F) == register and
                    page + ((add >> 10) & 0xFFF) == base + error_offset):
                references.append(offset)
                break
    _require(references, 'Kernelcache 失败文本没有可信的 ADR/ADRP 引用')

    for reference in sorted(set(references)):
        candidates = []
        lower = max(0x300, reference - 0x600)
        for branch_offset in range(reference - 4, lower - 1, -4):
            original = _word(data, branch_offset)
            # 0x14000000 is B; its BL counterpart has 0x94000000 here and
            # must never be bypassed.
            if (original & 0xFC000000) != 0x14000000:
                continue
            target = _decode_branch_target(base, branch_offset, original)
            target_offset = target - base
            if reference <= target_offset < min(len(data), reference + 0x100):
                candidates.append((branch_offset, target_offset, original))
        if not candidates:
            continue
        # Match Pass N's choice of the cleanup destination furthest into the
        # referenced block.  Require a single such target so coincidental B
        # instructions cannot make the selected patch ambiguous.
        max_target = max(item[1] for item in candidates)
        selected = [item for item in candidates if item[1] == max_target]
        _require(len(selected) == 1,
                 'Kernelcache Pass-N 返回分支不唯一，实际找到 {}'.format(len(selected)))
        branch_offset, target_offset, original = selected[0]
        return {
            'method': 'ios14_kernelcache_pass_n_return_bypass',
            'error_string_offset': error_offset,
            'reference_offsets': sorted(set(references)),
            'candidate_count': len(candidates),
            'reference_offset': reference,
            'branch_offset': branch_offset,
            'branch_target': target_offset,
            'original_word': '{:08x}'.format(original),
            'replacement_word': '{:08x}'.format(NOP),
        }
    raise PatchError('Kernelcache 失败路径前没有可信的 Pass-N 返回分支；拒绝猜测补丁位置')


def patch_ios14_kernelcache_error(image):
    """Bypass the structurally verified iOS 14 Pass-N kernelcache return."""
    _require(len(image) > IBOOT_BASE_OFFSET + 8, 'iBoot 文件过短')
    base = _u64(image, IBOOT_BASE_OFFSET)
    _require(base != 0 and base % 0x1000 == 0, 'iBoot 基址无效')
    data = bytearray(image)
    record = _find_kernelcache_error_patch(data, base)
    _write_word(data, record['branch_offset'], NOP)
    _require(_word(data, record['branch_offset']) == NOP,
             'Kernelcache 失败路径写入后校验失败')
    return bytes(data), record


def _iBoot_code_end(data):
    """Return a conservative end of executable iBoot code.

    iBoot 6723 images are raw payloads rather than Mach-O files.  Its last
    PAC/BTI function entry marks the trailing code area, with a small tail for
    functions whose entry is immediately before the read-only data section.
    Restricting the CTRR scan to this range prevents an instruction-shaped
    value in strings or other data from being changed.
    """
    start = (len(data) - 4) & ~3
    for offset in range(start, -1, -4):
        word = _word(data, offset)
        if word in (PACIBSP, 0xD503245F):  # PACIBSP or BTI C
            return min(len(data), offset + CTRR_CODE_TAIL)
    raise PatchError('无法确定 iBoot 可执行代码范围，拒绝扫描 CTRR')


def _ctrr_msr(word):
    """Decode a CTRR lockdown MSR, or return ``None`` for another opcode."""
    if (word & CTRR_MSR_MASK) != CTRR_MSR_VALUE:
        return None
    op0 = 2 + ((word >> 19) & 1)
    op1 = (word >> 16) & 7
    crn = (word >> 12) & 15
    crm = (word >> 8) & 15
    op2 = (word >> 5) & 7
    if not (op0 == 3 and op1 in (0, 4) and crn == 15 and crm == 2 and
            op2 in (2, 5)):
        return None
    level = 'EL1' if op1 == 0 else 'EL2'
    register = 'CTRR_{}_{}'.format('LOCK' if op2 == 5 else 'CTL', level)
    return {'register': register, 'op1': op1, 'op2': op2,
            'rt': word & 31}


def patch_ios14_ctrr_lockdown(image):
    """NOP only verified CTRR control/lock writes in an iOS 14 iBEC.

    This is the remaining generic iBoot preparation step in the public direct
    iBEC A12-family flow. A chain where no such write exists is still valid and
    is recorded explicitly; a missing executable-code boundary is not guessed.
    """
    _require(128 * 1024 <= len(image) <= 8 * 1024 * 1024,
             'iBoot 长度不在合理范围内')
    _require(b'iBoot-6723' in image[:2048],
             '不是受支持的 iOS 14 iBoot-6723 输入')
    data = bytearray(image)
    code_end = _iBoot_code_end(data)
    targets = []
    for offset in range(0, code_end - 3, 4):
        original = _word(data, offset)
        decoded = _ctrr_msr(original)
        if decoded is None:
            continue
        targets.append(dict(decoded, offset=offset,
                            original_word='{:08x}'.format(original)))
    _require(len(targets) <= 16,
             'CTRR 写入候选过多，拒绝修改不可信的 iBoot 布局')
    for target in targets:
        _write_word(data, target['offset'], NOP)
    for target in targets:
        _require(_word(data, target['offset']) == NOP,
                 'CTRR 补丁写入后校验失败')
    return bytes(data), {
        'method': 'ios14_ctrr_lockdown_nop',
        'code_end': code_end,
        'targets': targets,
        'changed_bytes': len(targets) * 4,
    }


def _is_csel_x(word):
    # CSEL Xd, Xn, Xm, cond.  Do not accept CSINC/CSINV/CSNEG or a W form.
    return (word & 0xFFE00C00) == 0x9A800000


def _encode_mov_x(destination, source):
    # MOV Xd, Xm is ORR Xd, XZR, Xm.
    return 0xAA0003E0 | (source << 16) | destination


def _all_offsets(data, needle):
    offsets, start = [], 0
    while True:
        offset = data.find(needle, start)
        if offset < 0:
            return offsets
        offsets.append(offset)
        start = offset + 1


def _unique_adr_ref(data, base, target, label):
    matches = []
    for offset in range(0x300, len(data) - 3, 4):
        word = _word(data, offset)
        if _is_adr(word) and _adr_target(base, offset, word) == base + target:
            matches.append(offset)
    _require(len(matches) == 1,
             '{} 的 ADR 引用必须唯一，实际找到 {}'.format(label, len(matches)))
    return matches[0]


def _scratch_slot(data, base, reference_offsets, needed):
    """Choose a long, unused help string reachable by every replacement ADR."""
    for needle, name in BOOTARGS_SCRATCHES:
        for offset in _all_offsets(data, needle):
            end = data.find(b'\0', offset)
            if end < 0 or end - offset + 1 < needed:
                continue
            target = base + offset
            if all(-(1 << 20) <= target - (base + ref) < (1 << 20)
                   for ref in reference_offsets):
                return offset, name
    raise PatchError('未找到可由 iOS 14 启动参数 ADR 安全引用的长字符串槽位')


def _verify_protected_bootarg_strings(before, after):
    """Prove that neither historic scratch candidate was overwritten."""
    _require(len(before) == len(after), 'iBoot 长度在启动参数校验中改变')
    protected = []
    for needle, name in BOOTARGS_SCRATCHES:
        offsets = _all_offsets(before, needle)
        _require(offsets, 'iBoot 缺少受保护的 {} 字符串'.format(name))
        for offset in offsets:
            _require(after[offset:offset + len(needle)] == needle,
                     'iBoot 的 {} 字符串被意外改写'.format(name))
        protected.append({'name': name, 'offsets': offsets})
    return protected


def verify_ios14_runtime_bootargs_only(before, after, bootargs):
    """Record the safe iOS 14 runtime boot-argument fallback.

    A live ``setenv`` immediately before ``bootx`` (with ``setenvnp`` only as
    fallback) supplies boot arguments for the current iBoot session.  The
    runtime does not issue ``saveenv`` or an NVRAM command.  Older code used
    ``_scratch_slot`` to make static paths point at a longer string.  The only
    suitable long slot in real early iOS 14 iBECs is the kernelcache path, so
    that strategy can prevent the handoff from loading the kernel at all.
    """
    try:
        encoded = bootargs.encode('ascii') + b'\0'
    except UnicodeEncodeError as error:
        raise PatchError('启动参数必须是 ASCII') from error
    _require(1 < len(encoded) <= 255, '启动参数长度不在安全范围内')
    protected = _verify_protected_bootarg_strings(before, after)
    return {
        'method': 'ios14_runtime_setenv_with_setenvnp_fallback',
        'bootargs': bootargs,
        'static_patch': False,
        'protected_strings': protected,
    }


def _write_word(data, offset, value):
    _put_word(data, offset, value)


def _find_late_empty_path(data, base, token_offset):
    """Recognise the iOS 14.5+ ``rd=md0`` parser's empty-argument path."""
    xref = _unique_adr_ref(data, base, token_offset, 'rd=md0')
    candidates = []
    for offset in range(xref - 4, max(0x300, xref - 44) - 1, -4):
        target = _decode_branch_target(base, offset, _word(data, offset))
        if target is None:
            continue
        target_offset = target - base
        if xref < target_offset < min(len(data) - 12, xref + 0x400):
            candidates.append((offset, target_offset))
    _require(len(candidates) == 1,
             'iOS 14.5+ 空启动参数分支必须唯一，实际找到 {}'.format(len(candidates)))
    branch_offset, branch_target = candidates[0]

    handler_candidates = []
    for offset in range(branch_target, min(len(data) - 12, branch_target + 24), 4):
        word = _word(data, offset)
        if not _is_adr(word):
            continue
        target = _adr_target(base, offset, word) - base
        if 0 <= target < len(data) and data[target] == 0:
            handler_candidates.append(offset)
    _require(len(handler_candidates) == 1,
             'iOS 14.5+ 空启动参数 ADR 必须唯一，实际找到 {}'.format(len(handler_candidates)))
    handler = handler_candidates[0]
    add_offset = handler + 8
    add = _word(data, add_offset)
    source = _word(data, handler) & 0x1F
    _require((add & 0xFF000000) == 0x91000000 and
             ((add >> 22) & 1) == 0 and ((add >> 5) & 0x1F) == source and
             ((add >> 10) & 0xFFF) == 1,
             'iOS 14.5+ 空启动参数长度计算不符合预期')
    return branch_offset, branch_target, handler, add_offset


def _find_early_csel_path(data, base, token_offset):
    """Recognise the iOS 14.0–14.4 CSEL argument-selection path."""
    xref = _unique_adr_ref(data, base, token_offset, '早期 rd=md0 启动参数')
    xref_register = _word(data, xref) & 0x1F
    csel_candidates = []
    for offset in range(xref + 4, min(len(data) - 3, xref + 0x20), 4):
        word = _word(data, offset)
        if _is_csel_x(word) and xref_register in (((word >> 5) & 0x1F),
                                                  ((word >> 16) & 0x1F)):
            csel_candidates.append(offset)
    _require(len(csel_candidates) == 1,
             '早期 iOS 14 的启动参数 CSEL 必须唯一，实际找到 {}'.format(len(csel_candidates)))
    csel = csel_candidates[0]
    csel_register = _word(data, csel) & 0x1F

    branches = []
    for offset in range(csel - 4, max(0x300, csel - 0x50) - 1, -4):
        target = _decode_branch_target(base, offset, _word(data, offset))
        if target is None:
            continue
        target_offset = target - base
        if csel < target_offset < min(len(data) - 4, csel + 0x800):
            branches.append((offset, target_offset))
    _require(len(branches) == 1,
             '早期 iOS 14 的默认启动参数分支必须唯一，实际找到 {}'.format(len(branches)))
    _branch, branch_target = branches[0]

    fallback_candidates = []
    for offset in range(branch_target, min(len(data) - 3, branch_target + 0x40), 4):
        word = _word(data, offset)
        if not _is_adr(word) or (word & 0x1F) != csel_register:
            continue
        target = _adr_target(base, offset, word) - base
        if 0 <= target < len(data) and data[target] == 0:
            fallback_candidates.append(offset)
    _require(len(fallback_candidates) == 1,
             '早期 iOS 14 的默认启动参数 ADR 必须唯一，实际找到 {}'.format(len(fallback_candidates)))
    return xref, csel, fallback_candidates[0]


def patch_ios14_effective_bootargs(image, bootargs):
    """Restore the original v22 A12 iOS 14 boot-argument path exactly.

    The old A12 tool chose one of the two structurally recognised iBoot
    layouts and rewrote the argument selection that ``bootx`` actually uses.
    It does not rely on a subsequently accepted ``setenv`` command.  This is
    intentionally retained as a standalone legacy-baseline primitive so the
    iOS 14 flow can use the same fail-closed path for every point release.
    """
    try:
        encoded = bootargs.encode('ascii') + b'\0'
    except UnicodeEncodeError as error:
        raise PatchError('启动参数必须是 ASCII') from error
    _require(1 < len(encoded) <= 255, '启动参数长度不在安全范围内')
    _require(len(image) > IBOOT_BASE_OFFSET + 8, 'iBoot 文件过短')
    base = _u64(image, IBOOT_BASE_OFFSET)
    _require(base != 0 and base % 0x1000 == 0, 'iBoot 基址无效')
    data = bytearray(image)

    late_offsets = _all_offsets(data, LATE_BOOTARGS)
    early_offsets = _all_offsets(data, EARLY_BOOTARGS)
    if len(late_offsets) == 1 and not early_offsets:
        token = late_offsets[0]
        branch, branch_target, handler, add = _find_late_empty_path(data, base, token)
        slot, scratch = _scratch_slot(data, base, (handler,), len(encoded))
        handler_word = _word(data, handler)
        add_word = _word(data, add)
        _write_word(data, branch, _encode_b(base + branch, base + branch_target))
        _write_word(data, handler, _encode_adr(handler_word & 0x1F, base + handler, base + slot))
        _write_word(data, add, (add_word & ~(0xFFF << 10)) | (len(encoded) << 10))
        data[slot:slot + len(encoded)] = encoded
        return bytes(data), {
            'method': 'ios14_5_plus_empty_bootargs_path',
            'bootargs': bootargs,
            'bootargs_offset': slot,
            'scratch': scratch,
            'branch_offset': branch,
            'branch_target': branch_target,
            'default_adr_offset': handler,
            'length_add_offset': add,
        }

    if len(early_offsets) == 1 and not late_offsets:
        token = early_offsets[0]
        xref, csel, fallback = _find_early_csel_path(data, base, token)
        slot, scratch = _scratch_slot(data, base, (xref, fallback), len(encoded))
        xref_word, fallback_word = _word(data, xref), _word(data, fallback)
        xref_register = xref_word & 0x1F
        destination = _word(data, csel) & 0x1F
        _write_word(data, xref, _encode_adr(xref_register, base + xref, base + slot))
        _write_word(data, csel, _encode_mov_x(destination, xref_register))
        _write_word(data, fallback,
                    _encode_adr(fallback_word & 0x1F, base + fallback, base + slot))
        data[slot:slot + len(encoded)] = encoded
        return bytes(data), {
            'method': 'ios14_0_to_14_4_csel_bootargs_path',
            'bootargs': bootargs,
            'bootargs_offset': slot,
            'scratch': scratch,
            'source_adr_offset': xref,
            'csel_offset': csel,
            'fallback_adr_offset': fallback,
        }

    raise PatchError('未识别到唯一的 iOS 14 有效启动参数布局（late={}, early={}）'.format(
        len(late_offsets), len(early_offsets)))


