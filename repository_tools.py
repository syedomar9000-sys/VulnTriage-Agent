from pathlib import Path
import os
import re


def read_file(repo_path: Path, file_path: str, start_line: int ,end_line: int):
    if start_line < 1 or end_line < start_line:
        return "Error: Invalid line range!"

    if end_line - start_line + 1 > 200:
        return "Requested range is too large. Maximum is 200 lines."

    full_path = repo_path / file_path

    repo_path = repo_path.resolve()
    full_path = full_path.resolve()

    if not repo_path.is_dir():
        return "Error: Repository path is not a directory."

    if not full_path.is_relative_to(repo_path):
        return "Access denied!"


    if full_path.is_file():
        try:
            lines = full_path.read_text().splitlines()

            if not lines:
                return "Error: The file is empty."

            if start_line > len(lines):
                return f"Error: Start line {start_line} exceeds the file length of {len(lines)} lines."
            if end_line > len(lines):
                end_line = len(lines)
        except(OSError,UnicodeDecodeError) as error:
            return f"Could not read file: {error}"


        selected_line = []
        for linenumber,line in enumerate(lines,start=1):
            if start_line <= linenumber <= end_line:
                selected_line.append(f"{linenumber}:{line}")
        return "\n".join(selected_line)

    else:
        return "File does not exist or Path is not a file."




def search_code(repo_path: Path, search_text: str):
    if not search_text.strip():
        return "Error: Search text cannot be empty."

    repo_path = repo_path.resolve()

    if not repo_path.is_dir():
        return "Error: Repository path is not a directory."

    results = []

    for root,dirs,files in os.walk(repo_path):
        dirs[:] = [
    directory for directory in dirs
    if directory not in {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        "dist"
    }
]
        # print("Diretory",root)
        # print("Subdirectories",dirs)
        # print("Files",files)


        for filename in files:
            # print("Current File:",filename)

            file_path = Path(root) / filename
            if file_path.is_symlink() or not file_path.is_file():
                continue
            # print("Full Path",file_path)

            if file_path.suffix in {".py",".js",".ts",".json",".yaml",".yml",".html"}:
                # print("Python file found:", file_path)

                try:
                    content = file_path.read_text()
                except (OSError, UnicodeDecodeError):
                    continue

                for line_number, line in enumerate(content.splitlines(),start=1):
                    if re.search(rf"\b{re.escape(search_text)}\b", line, re.IGNORECASE):
                        match = f"Match found in {file_path.relative_to(repo_path)}, line {line_number}: {line.strip()}"
                        results.append(match)
                        if len(results) == 100:
                            return results


    if results == []:
        return "No matches found."
    return results
