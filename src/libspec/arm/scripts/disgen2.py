import sys
import json
import logging
import pyparsing
import multiprocessing

from parser.ARMParser import ARMCodeParser
from ast.translators import CPPTranslatorVisitor, indent, NeedsSemiColon, TypeCheckerVisitor
from disgen import get_input_vars

def debug_lines(lines, printer):
    for i, line in enumerate(lines.split("\n")):
        printer("%2d: %s" % (i, line))

def transpile(instruction):
    code_parser = ARMCodeParser()
    classes = instruction["classes"]
    decoder_post = instruction["decoder_post"]
    description = instruction["description"]
    name = instruction["name"]
    operation = instruction["operation"]

    ret = True

    logging.info("Translating `%s` decoding" % name)
    if len(classes) > 1:
        logging.info("  Instruction has %u classes" % len(classes))

    try:
        for ins_class in classes:
            input_vars = get_input_vars(ins_class["pattern"])

            decoder = ins_class["decoder_pre"]
            if decoder_post:
                decoder += decoder_post

            decoder = str(decoder)

            # Skip empty decoders.
            if not decoder:
                continue

            decoder_ast = code_parser.parse(decoder)

        operation_ast = code_parser.parse(operation)

        for iv in input_vars:
            print iv
        debug_lines(decoder, printer=logging.info)
        debug_lines(operation, printer=logging.info)

        # type_checker = TypeCheckerVisitor()

        # body = ""
        # translator = CPPTranslatorVisitor(known_types=[], input_vars=input_vars)
        # for ast_statement in decoder_ast:
        #     code = translator.accept(None, ast_statement)

        # body = ""
        # translator = CPPTranslatorVisitor(known_types=[], input_vars=input_vars)
        # for ast_statement in operation_ast:
        #     code = translator.accept(None, ast_statement)

    except (RuntimeError, AssertionError, UnboundLocalError, IndexError, TypeError), e:
        logging.error("Translating `%s` operation: %r" % (name, e))
        debug_lines(operation, printer=logging.error)
        ret = False

    except pyparsing.ParseException, e:
        logging.error("Translating `%s` operation: %r" % (name, e))
        ret = False

    return ret


def create_decoders(n):
    with open("specification/ARMv8Instructions.json") as fd:
        instructions = json.load(fd)

    logging.info("Loaded %u" % len(instructions))

    # Create a per process code parser.
    def init():
        global code_parser
        code_parser = ARMCodeParser()

    # Create a pool of processing processes.
    pool = multiprocessing.Pool(initializer=init)
    # results = map(transpile, [instructions[n]])
    results = map(transpile, instructions)

    errors = results.count(False)
    logging.info("Number of errors: %u" % errors)

####
# Check if we can use things from
# https://github.com/eliben/pycparser/tree/master/pycparser
####


def main():
    """
    """
    # type_checker = TypeCheckerVisitor([])
    # return

    logging.basicConfig(level=logging.INFO)
    create_decoders(int(sys.argv[1]))


if __name__ == '__main__':
    main()
