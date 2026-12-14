package door

import (
	"strings"

	"golang.org/x/crypto/argon2"
)

// words is 256 short, distinct English words, one per byte, for the check
// code both screens show after pairing.
var words = strings.Fields(`
acorn actor adobe agent alarm album alley amber angle ankle apple apron
arena arrow aspen atlas attic award bacon badge bagel baker bamboo banjo
barn basil basket beach beard bench berry bison blade blanket bloom board
bonus boot bottle bread brick bridge brush bucket buffalo bugle cabin cactus
camel candle canoe canyon carrot castle cedar chalk cherry chess chimney cider
circus clock cloud clover cobra comet copper coral cotton cougar cowboy crane
crayon cricket crown cup daisy dancer delta desert diamond dinner dolphin donkey
dragon drum eagle easel echo elbow elm ember engine falcon feather fence fern
fiddle field finch flag flute forest fossil fox garden garlic gecko giant
ginger glacier globe goose grape gravel guitar hammer harbor harp hazel hedge
helmet heron hockey honey hornet horse igloo island ivory jacket jaguar jasmine
jelly jigsaw jungle kayak kettle kiwi koala ladder lagoon lantern lemon lily
lizard llama lobster locket lotus magnet mango maple marble meadow melon
mirror mitten monkey moose mosaic muffin nectar needle nickel noodle oasis ocean
olive onion orange orchid otter owl paddle panda parrot pasta peach pebble
pencil pepper piano pickle pigeon pillow pine pirate planet plum pocket pony
poppy potato pumpkin puzzle quail quartz quilt rabbit radish raven ribbon river
robot rocket rose ruby saddle salmon sandal satin scarf shell silver sketch
sled sparrow spider spoon squash stamp starfish stone sugar summer swan tablet
taco teapot tiger timber toast tomato topaz tractor trumpet tulip turtle
umbrella valley velvet violin volcano waffle walnut walrus wheat whistle
willow window wizard wolf yacht zebra zipper
`)

// checkWords makes n words from a pairing transcript. Argon2id makes each
// try slow, so someone sitting in the middle can't search for a pair of
// handshakes whose words happen to match in the seconds a pairing allows.
func checkWords(transcript []byte, label string, n int) string {
	k := argon2.IDKey(transcript, []byte("ssh-vault check "+label), 1, 64*1024, 4, uint32(n))
	out := make([]string, n)
	for i, b := range k {
		out[i] = words[b]
	}
	return strings.Join(out, " ")
}
