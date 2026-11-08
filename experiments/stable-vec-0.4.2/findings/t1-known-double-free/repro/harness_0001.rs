// Harness 0001 — stable-vec 0.4.2 / RUSTSEC-2026-0267 (panic-safety in BitVecCore::clear)
//
// 输入协议: canonical v1 —— 每 3 字节一条记录 (code, a, b)，由工具提供的
// `next_op(u) -> Option<Op>` 解码；本文件不自行分帧。
// 空输入 => 循环不执行 => 直接 exit 0。
// 本路覆盖 API 组（构造与生命周期）:
//   StableVec::new / StableVecFacade::push / remove_last / remove /
//   first_filled_slot_from / num_elements / clear / capacity(隐式)
//
// 靶点构造: 元素类型 `Boom` 内含一个裸指针堆分配（不随槽内存改变）。
// BitVecCore::clear 先对每个 occupied slot drop_in_place，全部成功后才清
// occupancy bits 与 len。若 Drop 在 clear 期间 panic，元数据不更新；容器随后
// drop 时 BitVecCore::drop 会再次 clear，对同一槽再次 drop_in_place，
// Boom::drop 第二次执行时对同一指针再 dealloc -> double free (ASan 可观测)。

use std::alloc::{alloc, dealloc, Layout};
use std::panic::{catch_unwind, set_hook, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Once;

use stable_vec::StableVec;

/// 全局开关：true 时下一次 Boom::drop 会 panic（模拟 drop 中途失败）。
static ARMED: AtomicBool = AtomicBool::new(false);
static HOOK: Once = Once::new();

fn arm() {
    ARMED.store(true, Ordering::SeqCst);
}

fn disarm() {
    ARMED.store(false, Ordering::SeqCst);
}

/// 自定义元素：堆分配由裸指针持有，指针值本身永不改写，
/// 因此对同一个槽第二次 drop_in_place 必然二次 dealloc。
struct Boom {
    inner: *mut u64,
}

impl Boom {
    fn new(v: u64) -> Self {
        let p = unsafe { alloc(Layout::new::<u64>()) } as *mut u64;
        assert!(!p.is_null(), "oom");
        unsafe { p.write(v) };
        Boom { inner: p }
    }
}

impl Clone for Boom {
    fn clone(&self) -> Self {
        Boom::new(unsafe { *self.inner })
    }
}

impl std::fmt::Debug for Boom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Boom({:p})", self.inner)
    }
}

impl Drop for Boom {
    fn drop(&mut self) {
        let first = ARMED.swap(false, Ordering::SeqCst);
        // 释放堆分配；槽内存里的指针值保持不变（悬挂）。
        unsafe { dealloc(self.inner as *mut u8, Layout::new::<u64>()) };
        if first {
            // panic-safety 缺陷触发点：panic 导致 clear 不更新 occupancy/len。
            panic!("boom during Boom::drop");
        }
    }
}

pub fn harness(u: &mut arbitrary::Unstructured<'_>) {
    // libfuzzer 默认 panic hook 会 abort；静音后 catch_unwind 才有效。
    HOOK.call_once(|| {
        set_hook(Box::new(|_| {}));
    });

    let mut sv: StableVec<Boom> = StableVec::new();
    let mut sink: usize = 0usize;

    while let Some(op) = next_op(u) {
        match op.code % 16 {
            // 0: push —— 限制规模保证单次输入执行时间短。
            0 => {
                if sv.num_elements() < 48 {
                    sink = sink.wrapping_add(sv.push(Boom::new(op.b as u64)));
                }
            }
            // 1: pop（本 crate 无 pop，等价用 remove_last）
            1 => {
                if let Some(e) = sv.remove_last() {
                    sink = sink.wrapping_add(e.inner as usize);
                }
            }
            // 3: remove —— 先取一个真实存在的槽位，绝不踩索引越界契约。
            3 => {
                if let Some(i) = sv.first_filled_slot_from(0) {
                    if let Some(e) = sv.remove(i) {
                        sink = sink.wrapping_add(e.inner as usize);
                    }
                }
            }
            // 5: clear —— 在 catch_unwind 中触发 Drop panic。
            5 => {
                if sv.num_elements() > 0 {
                    arm();
                    let _ = catch_unwind(AssertUnwindSafe(|| sv.clear()));
                    disarm();
                }
            }
            _ => {}
        }
    }

    // 容器 drop -> BitVecCore::drop -> clear -> 对残留 occupied slot
    // 再次 drop_in_place -> 同一指针二次 dealloc。
    drop(sv);

    if sink == usize::MAX {
        println!("unreachable");
    }
}
