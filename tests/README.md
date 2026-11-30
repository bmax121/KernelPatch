# ARM64 兼容性回归

依赖：Python 3.9+、64 位主机 C 编译器（默认 `cc`，可通过 `CC` 指定）。

在仓库根目录执行：

```sh
python3 -m unittest discover -s tests -p 'test_arm64_compat.py' -v
```

检查包括实际 AVC 参数选择器、两个 PAC 改写表达式，以及 scratch 描述符、
物理 memblock API 选择和跨页复制边界。复制检查属于模型测试，部分检查验证源码结构；
它们不替代 QEMU、编译后镜像或真机启动回归。测试不需要设备镜像或认证材料。
