# e4ppx
e4pp extends

`e4ppx` contains optional higher-level extensions for `e4pp`, including SSL
and legacy WebSocket helpers that are not part of the core event wrapper.

The canonical CMake target is `E4PPX::e4ppx`:

```cmake
add_subdirectory(path/to/e4ppx)
target_link_libraries(my-target PRIVATE E4PPX::e4ppx)
```
