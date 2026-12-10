from pathlib import Path

# Jin folders ke andar humne nahi ghusna unki list
IGNORE_DIRS = {".git", ".venv", "node_modules", "__pycache__"}

def print_directory_tree(dir_path: Path, prefix: str = ""):
    # 1. Check karein ke folder exist karta hai ya nahi
    if not dir_path.is_dir():
        print(f"{prefix}[Error: '{dir_path}' nahi mila]")
        return

    # 2. Files read karein aur PermissionError ko handle karein taake program crash na ho
    try:
        # iterdir() direct sorted() mein jaa raha hai (list() lagane ki zaroorat nahi)
        raw_contents = sorted(dir_path.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
    except PermissionError:
        print(f"{prefix}[Permission Denied]")
        return

    # 3. Faltu folders ko filter out karein (.git, node_modules wagaira)
    contents = [p for p in raw_contents if p.name not in IGNORE_DIRS]

    # 4. Tree branches print karein
    for i, path in enumerate(contents):
        is_last = (i == len(contents) - 1)
        connector = "└── " if is_last else "├── "
        display_name = f"{path.name}/" if path.is_dir() else path.name

        print(f"{prefix}{connector}{display_name}")

        # Agar folder hai to recursion ke zariye andar jao
        if path.is_dir():
            next_prefix = prefix + ("    " if is_last else "│   ")
            print_directory_tree(path, next_prefix)


if __name__ == "__main__":
    target = Path.cwd()
    print(f"{target.name}/")
    print_directory_tree(target)
