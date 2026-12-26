"""디스크나 DB의 사본을 모두에게 공개하는 명령과 그 기록."""

import json

import pytest

from lab.cloud_log import look_cloud
from lab.code_check import check_code

TITLE = "디스크나 DB의 사본을 모두에게 공개함"


def lines(code):
    return [i.line for i in check_code("#!/bin/sh\n" + code + "\n", lang="shell").issues if i.title == TITLE]


@pytest.mark.parametrize("code", [
    "aws ec2 modify-snapshot-attribute --snapshot-id snap-1 --attribute createVolumePermission --operation-type add --group-names all",
    "aws ec2 modify-snapshot-attribute --snapshot-id snap-1 \\\n  --attribute createVolumePermission \\\n  --operation-type add --group-names all",
    "aws --region us-east-1 ec2 modify-image-attribute --image-id ami-1 --launch-permission \"Add=[{Group=all}]\"",
    "aws rds modify-db-snapshot-attribute --db-snapshot-identifier a --attribute-name restore --values-to-add all",
    "aws rds modify-db-cluster-snapshot-attribute --db-cluster-snapshot-identifier a --attribute-name restore --values-to-add '[\"all\"]'",
])
def test_public(code):
    assert lines(code) == [2]


@pytest.mark.parametrize("code", [
    "aws ec2 modify-snapshot-attribute --snapshot-id snap-1 --attribute createVolumePermission --operation-type add --user-ids 111122223333",
    "aws ec2 modify-snapshot-attribute --snapshot-id snap-1 --attribute createVolumePermission --operation-type remove --group-names all",
    "aws ec2 modify-image-attribute --image-id ami-1 --launch-permission \"Remove=[{Group=all}]\"",
    "# aws ec2 modify-snapshot-attribute --operation-type add --group-names all",
    "aws ec2 modify-snapshot-attribute --snapshot-id snap-1 --user-ids 1\necho --group-names all",
    "aws ec2 describe-snapshots --owner-ids self --group-names all",
])
def test_private(code):
    assert not lines(code)


def event(name, **more):
    return {"eventTime": "2028-07-19T05:34:50Z", "eventName": name, "eventSource": "ec2.amazonaws.com", "userIdentity": {"type": "IAMUser", "userName": "a"}, "sourceIPAddress": "198.51.100.14", **more}


def test_log_of_taken_copies():
    service = {"userIdentity": {"type": "AWSService"}, "eventType": "AwsServiceEvent"}
    found = {f.title: f.severity for f in look_cloud(json.dumps([
        event("SharedSnapshotCopyInitiated", **service), event("SharedSnapshotVolumeCreated", **service), event("DisableSnapshotBlockPublicAccess"), event("CreateSnapshot")])).findings}
    assert found == {"공유한 디스크 사본을 다른 계정이 가져감": "높음", "사본의 공개 막기를 끔": "중간"}
