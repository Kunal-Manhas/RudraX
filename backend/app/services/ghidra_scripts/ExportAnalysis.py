
# Ghidra Python script
# Exports basic static analysis evidence to JSON.

import json
import os

from ghidra.program.model.listing import Function
from ghidra.util.task import ConsoleTaskMonitor


def get_functions():
    functions = []

    function_manager = currentProgram.getFunctionManager()
    iterator = function_manager.getFunctions(True)

    while iterator.hasNext():
        function = iterator.next()

        functions.append({
            "name": function.getName(),
            "entry_point": str(function.getEntryPoint()),
            "is_thunk": function.isThunk(),
            "is_external": function.isExternal(),
        })

    return functions


def get_imports():
    imports = []

    symbol_table = currentProgram.getSymbolTable()
    symbols = symbol_table.getExternalSymbols()

    while symbols.hasNext():
        symbol = symbols.next()

        imports.append({
            "name": symbol.getName(),
            "address": str(symbol.getAddress()),
        })

    return imports


def get_strings():
    strings = []

    listing = currentProgram.getListing()
    data_iterator = listing.getDefinedData(True)

    while data_iterator.hasNext():
        data = data_iterator.next()

        if data.hasStringValue():
            value = data.getValue()

            if value is not None:
                strings.append({
                    "address": str(data.getAddress()),
                    "value": str(value),
                })

    return strings


output_path = os.environ.get("GHIDRA_EXPORT_PATH")

if not output_path:
    printerr("GHIDRA_EXPORT_PATH environment variable is missing.")
    exit()

result = {
    "program_name": currentProgram.getName(),
    "executable_format": currentProgram.getExecutableFormat(),
    "language": str(currentProgram.getLanguageID()),
    "functions": get_functions(),
    "imports": get_imports(),
    "strings": get_strings(),
}

with open(output_path, "w") as output_file:
    json.dump(result, output_file, indent=2)

print("Ghidra evidence exported to: " + output_path)